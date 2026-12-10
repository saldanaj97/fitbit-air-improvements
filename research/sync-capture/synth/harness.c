/*
 * Synthetic Fitbit-Air-like peers for the sync-capture end-to-end check.
 *
 * Derived from medpar/pebble tests/native_transport_test.c (MIT, Copyright (c) 2026 Mario (medpar)):
 * the fork-two-peers-over-a-datagram-socketpair structure, the Golden Gate data source and sink
 * glue, and the stack construction. See ../THIRD_PARTY.md. Ferry's changes are MIT.
 *
 * Two processes (Golden Gate's NIP interface is process-global):
 *   NODE (parent): DTLS client, Gattlink node. Plays the band.
 *   HUB  (child) : DTLS server with a key resolver, Gattlink hub. Plays Google Health.
 * Every Gattlink packet each side hands to the "radio" is logged with a monotonic timestamp, so
 * make_pklg.py can turn the exchange into a PacketLogger trace.
 *
 * Everything here is SYNTHETIC: the keys are derived from a fixed formula (not real keys) and the
 * "health data" is a deterministic counter pattern.
 *
 * usage: harness <log prefix> main|bootstrap
 *   writes <prefix>.hub.log (packets the hub sent) and <prefix>.node.log (packets the node sent):
 *   lines of "<microseconds> <hex>".
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "xp/coap/gg_coap.h"
#include "xp/coap/gg_coap_blockwise.h"
#include "xp/common/gg_common.h"
#include "xp/loop/gg_loop.h"
#include "xp/module/gg_module.h"
#include "xp/stack_builder/gg_stack_builder.h"
#include "xp/tls/gg_tls.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "Check failed line %d: %s\n", __LINE__, #x); exit(1); } } while (0)

/* ---- synthetic constants (mirrored in synth_check.py) ---- */
#define GATTLINK_MTU 244
#define BLOCK_SIZE 256
#define RECORDS 270          /* records per dump body */
#define ADVANCE 20           /* records the second dump has moved forward by */
#define T0 1781524800u       /* synthetic base time; record i has timestamp T0 + 60 * i */
#define KEY_ID_PRIMARY 0x0A0B0C01u
#define KEY_ID_SECONDARY 0x0A0B0C02u
#define IDENTITY_MD "MD-0A0B0C02-5F5E1000"          /* the node uses the SECONDARY key */
#define IDENTITY_BOOTSTRAP "BOOTSTRAP"

/* Synthetic key bytes. key[i] = (base + 7 * i) mod 256. Not a real key. */
static void synthetic_key(uint8_t out[16], unsigned base) {
    for (unsigned i = 0; i < 16; i++) out[i] = (uint8_t)(base + 7 * i);
}

/* ---- deterministic synthetic dump body ---- */
static size_t put_varint(uint8_t* out, uint64_t v) {
    size_t n = 0;
    while (v >= 0x80) { out[n++] = (uint8_t)(v | 0x80); v >>= 7; }
    out[n++] = (uint8_t)v;
    return n;
}

/* body = f1 varint 1, then RECORDS x f2 { f1 varint timestamp, f2 varint value, f3 fixed32 flags } */
static size_t build_dump(unsigned generation, uint8_t* out) {
    size_t n = 0;
    out[n++] = 0x08; out[n++] = 0x01;
    unsigned start = generation > 1 ? ADVANCE : 0;
    for (unsigned i = start; i < start + RECORDS; i++) {
        uint8_t rec[32]; size_t r = 0;
        rec[r++] = 0x08; r += put_varint(rec + r, T0 + 60u * i);
        rec[r++] = 0x10; r += put_varint(rec + r, (i * 37u + 11u) % 1000u);
        uint32_t flags = 0xA5000000u | i;
        rec[r++] = 0x1D; memcpy(rec + r, &flags, 4); r += 4;   /* little-endian host */
        out[n++] = 0x12; out[n++] = (uint8_t)r; memcpy(out + n, rec, r); n += r;
    }
    return n;
}

static uint32_t last_timestamp(unsigned generation) {
    unsigned start = generation > 1 ? ADVANCE : 0;
    return T0 + 60u * (start + RECORDS - 1);
}

/* ---- synthetic OPAQUE bodies (scenario opaque:N) ----
 * Stand-ins for bodies that are not protobuf: an 8-byte constant-ish header (4 constant bytes, a 2-byte
 * big-endian length field = size - 6, a 1-byte message counter, 1 constant byte), then pseudo-random bytes.
 * The dump (700 B) carries counter N, the response PUT (400 B) carries N + 1. */
#define OPAQUE_DUMP_SIZE 700
#define OPAQUE_PUT_SIZE 400
static unsigned opaque_start = 0;   /* 0 = off */
static const char EVENT_ID[] = "a1b2c3d4e5f607";   /* 14 synthetic characters */
static void build_opaque(unsigned counter, size_t total, uint8_t* out) {
    out[0] = 0xC3; out[1] = 0x5A; out[2] = 0x01; out[3] = 0x00;
    out[4] = (uint8_t)((total - 6) >> 8); out[5] = (uint8_t)((total - 6) & 0xFF);
    out[6] = (uint8_t)counter; out[7] = 0x7E;
    uint32_t x = 0x9E3779B9u ^ (counter * 2654435761u);
    for (size_t i = 8; i < total; i++) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; out[i] = (uint8_t)(x >> 8); }
}

/* ---- transport glue ---- */
static struct timespec base_time;
static uint64_t now_us(void) {
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)(t.tv_sec - base_time.tv_sec) * 1000000u + (uint64_t)((t.tv_nsec - base_time.tv_nsec) / 1000);
}

typedef struct {
    GG_IMPLEMENTS(GG_DataSource);
    GG_IMPLEMENTS(GG_DataSink);
    GG_DataSink* incoming;
    int fd;
    FILE* log;
} Link;

static GG_Result link_set_sink(GG_DataSource* _self, GG_DataSink* sink) {
    Link* self = GG_SELF(Link, GG_DataSource); self->incoming = sink; return GG_SUCCESS;
}
static GG_Result link_put(GG_DataSink* _self, GG_Buffer* buffer, const GG_BufferMetadata* metadata) {
    (void)metadata; Link* self = GG_SELF(Link, GG_DataSink);
    size_t size = GG_Buffer_GetDataSize(buffer); const uint8_t* data = GG_Buffer_GetData(buffer);
    fprintf(self->log, "%llu ", (unsigned long long)now_us());
    for (size_t i = 0; i < size; i++) fprintf(self->log, "%02x", data[i]);
    fputc('\n', self->log); fflush(self->log);
    CHECK(write(self->fd, data, size) == (ssize_t)size);
    return GG_SUCCESS;
}
static GG_Result link_listener(GG_DataSink* self, GG_DataSinkListener* l) { (void)self; (void)l; return GG_SUCCESS; }
GG_IMPLEMENT_INTERFACE(Link, GG_DataSource) { link_set_sink };
GG_IMPLEMENT_INTERFACE(Link, GG_DataSink) { link_put, link_listener };

static void link_init(Link* l, int fd, FILE* log) {
    memset(l, 0, sizeof(*l)); l->fd = fd; l->log = log;
    GG_SET_INTERFACE(l, Link, GG_DataSource);
    GG_SET_INTERFACE(l, Link, GG_DataSink);
}

static void link_pump(Link* l) {
    uint8_t bytes[1024]; ssize_t n;
    while ((n = recv(l->fd, bytes, sizeof(bytes), MSG_DONTWAIT)) > 0) {
        GG_DynamicBuffer* b = NULL; CHECK(!GG_DynamicBuffer_Create((size_t)n, &b));
        CHECK(!GG_DynamicBuffer_SetData(b, bytes, (size_t)n));
        CHECK(l->incoming);
        GG_Result r = GG_DataSink_PutData(l->incoming, GG_DynamicBuffer_AsBuffer(b), NULL);
        (void)r;
        GG_DynamicBuffer_Release(b);
    }
}

static int dtls_in_session(GG_Stack* stack) {
    GG_DtlsProtocolStatus st;
    return !GG_Stack_GetDtlsProtocolStatus(stack, &st) && st.state == GG_TLS_STATE_SESSION;
}

static GG_CoapMessageOptionParam opt_path(const char* s) {
    GG_CoapMessageOptionParam o = GG_COAP_MESSAGE_OPTION_PARAM_STRING_L(URI_PATH, s, strlen(s)); return o;
}

/* ====================================================================== NODE (the band) */
typedef struct {
    GG_IMPLEMENTS(GG_CoapRequestHandler);
    GG_IMPLEMENTS(GG_CoapResponseListener);
    GG_CoapBlockwiseServerHelper helper;
    unsigned generation;
    uint8_t body[8192]; size_t body_size;
    int requested, request_done, dumps_served, acks;
} Node;

static GG_CoapRequestHandlerResult node_request(GG_CoapRequestHandler* _self, GG_CoapEndpoint* endpoint,
        const GG_CoapMessage* msg, GG_CoapResponder* responder, const GG_BufferMetadata* metadata,
        GG_CoapMessage** result) {
    (void)responder; (void)metadata; Node* self = GG_SELF(Node, GG_CoapRequestHandler);
    GG_CoapMessageOption o0, o1;
    CHECK(!GG_CoapMessage_GetOption(msg, GG_COAP_MESSAGE_OPTION_URI_PATH, &o0, 0));
    memset(&o1, 0, sizeof(o1));
    (void)GG_CoapMessage_GetOption(msg, GG_COAP_MESSAGE_OPTION_URI_PATH, &o1, 1);
    int method = GG_CoapMessage_GetCode(msg);
    if (o1.value.string.length == 4 && !memcmp(o1.value.string.chars, "dump", 4)) {
        CHECK(method == GG_COAP_METHOD_GET);
        bool resent; GG_Result r = GG_CoapBlockwiseServerHelper_OnRequest(&self->helper, msg, &resent);
        if (r) return r;
        if (self->helper.block_info.offset == 0) {
            if (opaque_start) { self->body_size = OPAQUE_DUMP_SIZE; build_opaque(opaque_start, OPAQUE_DUMP_SIZE, self->body); }
            else self->body_size = build_dump(self->generation, self->body);
            uint8_t etag[2] = { (uint8_t)self->generation, 0x5A };
            GG_CoapBlockwiseServerHelper_SetEtag(&self->helper, etag, 2);
        }
        size_t size = self->helper.block_info.size; bool more;
        if (GG_FAILED(GG_CoapMessageBlockInfo_AdjustAndGetChunkSize(self->helper.block_info.offset, &size, &more, self->body_size)))
            return GG_COAP_MESSAGE_CODE_BAD_OPTION;
        self->helper.block_info.more = more;
        if (!more) self->dumps_served++;
        return GG_CoapBlockwiseServerHelper_CreateResponse(&self->helper, endpoint, msg, GG_COAP_MESSAGE_CODE_CONTENT,
                NULL, 0, self->body + self->helper.block_info.offset, size, result);
    }
    if (opaque_start && o1.value.string.length == 8 && !memcmp(o1.value.string.chars, "response", 8)) {
        CHECK(method == GG_COAP_METHOD_PUT && GG_CoapMessage_GetPayloadSize(msg) == OPAQUE_PUT_SIZE);
        uint8_t expect[OPAQUE_PUT_SIZE]; build_opaque(opaque_start + 1, OPAQUE_PUT_SIZE, expect);
        CHECK(!memcmp(expect, GG_CoapMessage_GetPayload(msg), OPAQUE_PUT_SIZE));
        self->acks++;
        return GG_CoapEndpoint_CreateResponse(endpoint, msg, GG_COAP_MESSAGE_CODE_CHANGED, NULL, 0, NULL, 0, result);
    }
    if (o1.value.string.length == 13 && !memcmp(o1.value.string.chars, "ack-synthetic", 13)) {
        CHECK(method == GG_COAP_METHOD_PUT);
        /* body is {f1 varint = timestamp of the last record received, f2 varint = 1} */
        const uint8_t* p = GG_CoapMessage_GetPayload(msg);
        CHECK(GG_CoapMessage_GetPayloadSize(msg) >= 7 && p[0] == 0x08);
        uint64_t ts = 0; unsigned shift = 0, i = 1;
        while (p[i] & 0x80) { ts |= (uint64_t)(p[i] & 0x7f) << shift; shift += 7; i++; }
        ts |= (uint64_t)p[i] << shift;
        CHECK(ts == last_timestamp(1));
        self->generation = 2;   /* the band "advances" */
        self->acks++;
        return GG_CoapEndpoint_CreateResponse(endpoint, msg, GG_COAP_MESSAGE_CODE_CHANGED, NULL, 0, NULL, 0, result);
    }
    if (o0.value.string.length == 8 && !memcmp(o0.value.string.chars, "settings", 8)) {
        static const uint8_t settings[] = { 0x0a, 0x04, 0x08, 0x02, 0x10, 0x01 };
        return GG_CoapEndpoint_CreateResponse(endpoint, msg, GG_COAP_MESSAGE_CODE_CONTENT, NULL, 0,
                                              settings, sizeof(settings), result);
    }
    return GG_COAP_MESSAGE_CODE_NOT_FOUND;
}
GG_IMPLEMENT_INTERFACE(Node, GG_CoapRequestHandler) { node_request };

static void node_ack(GG_CoapResponseListener* s) { (void)s; }
static void node_error(GG_CoapResponseListener* s, GG_Result c, const char* m) { (void)s; (void)c; (void)m; CHECK(0); }
static void node_response(GG_CoapResponseListener* _self, GG_CoapMessage* m) {
    Node* self = GG_SELF(Node, GG_CoapResponseListener);
    CHECK(GG_CoapMessage_GetCode(m) == GG_COAP_MESSAGE_CODE_CHANGED);
    self->request_done = 1;
}
GG_IMPLEMENT_INTERFACE(Node, GG_CoapResponseListener) { node_ack, node_error, node_response };

static int run_node(int fd, FILE* log, int bootstrap, pid_t node_child) {
    CHECK(!GG_Module_Initialize());
    GG_Loop* loop = NULL; CHECK(!GG_Loop_Create(&loop)); CHECK(!GG_Loop_BindToCurrentThread(loop));
    Link link; link_init(&link, fd, log);
    Node node; memset(&node, 0, sizeof(node)); node.generation = 1;
    GG_CoapBlockwiseServerHelper_Init(&node.helper, GG_COAP_MESSAGE_OPTION_BLOCK2, BLOCK_SIZE);
    GG_SET_INTERFACE(&node, Node, GG_CoapRequestHandler);
    GG_SET_INTERFACE(&node, Node, GG_CoapResponseListener);

    uint8_t key[16]; const char* identity;
    if (bootstrap) { synthetic_key(key, 0x55); identity = IDENTITY_BOOTSTRAP; }
    else { synthetic_key(key, 0xA0); identity = IDENTITY_MD; }
    static const uint16_t ciphers[] = { GG_TLS_PSK_WITH_AES_128_CCM };
    GG_TlsClientOptions tls = { .base = { ciphers, 1 }, .psk_identity = (const uint8_t*)identity,
        .psk_identity_size = strlen(identity), .psk = key, .psk_size = 16 };
    GG_StackElementGattlinkParameters gl = { .initial_max_fragment_size = GATTLINK_MTU };
    GG_StackBuilderParameters params[] = { { GG_STACK_ELEMENT_TYPE_DTLS_CLIENT, &tls }, { GG_STACK_ELEMENT_TYPE_GATTLINK, &gl } };
    GG_Stack* stack = NULL;
    CHECK(!GG_StackBuilder_BuildStack("DSNG", params, 2, GG_STACK_ROLE_NODE, NULL, loop,
                                      GG_CAST(&link, GG_DataSource), GG_CAST(&link, GG_DataSink), &stack));
    GG_StackElementPortInfo top;
    CHECK(!GG_Stack_GetPortById(stack, GG_STACK_ELEMENT_ID_TOP, GG_STACK_PORT_ID_TOP, &top));
    GG_CoapEndpoint* ep = NULL;
    CHECK(!GG_CoapEndpoint_Create(GG_Loop_GetTimerScheduler(loop), top.sink, top.source, &ep));
    CHECK(!GG_CoapEndpoint_RegisterRequestHandler(ep, "sync/dump", GG_COAP_REQUEST_HANDLER_FLAG_ALLOW_GET, GG_CAST(&node, GG_CoapRequestHandler)));
    CHECK(!GG_CoapEndpoint_RegisterRequestHandler(ep, "sync/ack-synthetic", GG_COAP_REQUEST_HANDLER_FLAG_ALLOW_PUT, GG_CAST(&node, GG_CoapRequestHandler)));
    CHECK(!GG_CoapEndpoint_RegisterRequestHandler(ep, "sync/response", GG_COAP_REQUEST_HANDLER_FLAG_ALLOW_PUT, GG_CAST(&node, GG_CoapRequestHandler)));
    CHECK(!GG_CoapEndpoint_RegisterRequestHandler(ep, "settings", GG_COAP_REQUEST_HANDLER_FLAG_ALLOW_GET, GG_CAST(&node, GG_CoapRequestHandler)));
    CHECK(!GG_Stack_Start(stack));

    int exit_code = 1;
    for (unsigned step = 0; step < 90000; step++) {
        uint32_t delay; CHECK(!GG_Loop_DoWork(loop, 0, &delay));
        link_pump(&link);
        if (dtls_in_session(stack) && !node.requested && !bootstrap) {
            /* The band tells the phone it wants to sync. */
            static const uint8_t req_plain[] = { 0x08, 0x01, 0x12, 0x04, 0x08, 0x07, 0x10, 0x01 };
            uint8_t req_event[2 + 14] = { 0x0a, 0x0e };      /* field 1: the 14-character event id */
            memcpy(req_event + 2, EVENT_ID, 14);
            const uint8_t* req = opaque_start ? req_event : req_plain;
            size_t req_size = opaque_start ? sizeof(req_event) : sizeof(req_plain);
            GG_CoapMessageOptionParam o[2] = { opt_path("sync"), opt_path("request") };
            o[0].next = NULL;
            GG_CoapRequestHandle h;
            CHECK(!GG_CoapEndpoint_SendRequest(ep, GG_COAP_METHOD_POST, o, 2, req, req_size, NULL,
                                               GG_CAST(&node, GG_CoapResponseListener), &h));
            node.requested = 1;
        }
        int st; pid_t done = waitpid(node_child, &st, WNOHANG);
        CHECK(done >= 0);
        if (done == node_child) { exit_code = (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : 1; node_child = 0; break; }
        usleep(1000);
    }
    CHECK(!node_child);
    if (!bootstrap) CHECK(node.request_done && node.dumps_served == (opaque_start ? 1 : 2) && node.acks == 1);
    GG_DataSource_SetDataSink(top.source, NULL); GG_CoapEndpoint_Destroy(ep);
    GG_Stack_Destroy(stack); GG_Loop_Destroy(loop);
    return exit_code;
}

/* ====================================================================== HUB (the phone) */
typedef struct {
    GG_IMPLEMENTS(GG_TlsKeyResolver);
    GG_IMPLEMENTS(GG_CoapRequestHandler);
    GG_IMPLEMENTS(GG_CoapResponseListener);
    GG_IMPLEMENTS(GG_CoapBlockwiseResponseListener);
    uint8_t primary[16], secondary[16], bootstrap_key[16];
    int bootstrap;
    int request_seen, put_done, dumps_done, settings_done;
    uint8_t body[8192]; size_t body_size;
} Hub;

static GG_Result hub_resolve(GG_TlsKeyResolver* _self, const uint8_t* id, size_t n, uint8_t* key, size_t* key_size) {
    Hub* self = GG_SELF(Hub, GG_TlsKeyResolver);
    const uint8_t* src = NULL;
    if (self->bootstrap) { if (n == 9 && !memcmp(id, IDENTITY_BOOTSTRAP, 9)) src = self->bootstrap_key; }
    else if (n == 20 && !memcmp(id, "MD-0A0B0C01-", 12)) src = self->primary;
    else if (n == 20 && !memcmp(id, "MD-0A0B0C02-", 12)) src = self->secondary;
    if (!src) return GG_ERROR_NO_SUCH_ITEM;
    CHECK(*key_size >= 16); memcpy(key, src, 16); *key_size = 16;
    return GG_SUCCESS;
}
GG_IMPLEMENT_INTERFACE(Hub, GG_TlsKeyResolver) { hub_resolve };

static GG_CoapRequestHandlerResult hub_request(GG_CoapRequestHandler* _self, GG_CoapEndpoint* endpoint,
        const GG_CoapMessage* msg, GG_CoapResponder* responder, const GG_BufferMetadata* metadata,
        GG_CoapMessage** result) {
    (void)responder; (void)metadata; Hub* self = GG_SELF(Hub, GG_CoapRequestHandler);
    CHECK(GG_CoapMessage_GetCode(msg) == GG_COAP_METHOD_POST);
    CHECK(GG_CoapMessage_GetPayloadSize(msg) == (opaque_start ? 16u : 8u));
    self->request_seen = 1;
    return GG_CoapEndpoint_CreateResponse(endpoint, msg, GG_COAP_MESSAGE_CODE_CHANGED, NULL, 0, NULL, 0, result);
}
GG_IMPLEMENT_INTERFACE(Hub, GG_CoapRequestHandler) { hub_request };

static void hub_ack(GG_CoapResponseListener* s) { (void)s; }
static void hub_error(GG_CoapResponseListener* s, GG_Result c, const char* m) { (void)s; (void)c; (void)m; CHECK(0); }
static void hub_response(GG_CoapResponseListener* _self, GG_CoapMessage* m) {
    Hub* self = GG_SELF(Hub, GG_CoapResponseListener);
    if (self->bootstrap) { CHECK(GG_CoapMessage_GetCode(m) == GG_COAP_MESSAGE_CODE_CONTENT); self->settings_done = 1; }
    else { CHECK(GG_CoapMessage_GetCode(m) == GG_COAP_MESSAGE_CODE_CHANGED); self->put_done = 1; }
}
GG_IMPLEMENT_INTERFACE(Hub, GG_CoapResponseListener) { hub_ack, hub_error, hub_response };

static void hub_block(GG_CoapBlockwiseResponseListener* _self, GG_CoapMessageBlockInfo* info, GG_CoapMessage* m) {
    Hub* self = GG_SELF(Hub, GG_CoapBlockwiseResponseListener);
    CHECK(GG_CoapMessage_GetCode(m) == GG_COAP_MESSAGE_CODE_CONTENT);
    size_t n = GG_CoapMessage_GetPayloadSize(m);
    CHECK(info->offset == self->body_size && self->body_size + n <= sizeof(self->body));
    memcpy(self->body + self->body_size, GG_CoapMessage_GetPayload(m), n); self->body_size += n;
    if (!info->more) {
        uint8_t expect[8192]; size_t en;
        if (opaque_start) { en = OPAQUE_DUMP_SIZE; build_opaque(opaque_start, en, expect); }
        else en = build_dump((unsigned)self->dumps_done + 1, expect);
        CHECK(en == self->body_size && !memcmp(expect, self->body, en));
        self->body_size = 0; self->dumps_done++;
    }
}
static void hub_block_error(GG_CoapBlockwiseResponseListener* s, GG_Result c, const char* m) { (void)s; (void)c; (void)m; CHECK(0); }
GG_IMPLEMENT_INTERFACE(Hub, GG_CoapBlockwiseResponseListener) { hub_block, hub_block_error };

static void hub_get_dump(GG_CoapEndpoint* ep, Hub* hub, unsigned since) {
    static char query[2][24]; static int which = 0;
    char* q = query[which++ & 1]; snprintf(q, sizeof(query[0]), "since=%u", since);
    GG_CoapMessageOptionParam o[3] = { opt_path("sync"), opt_path("dump"),
        GG_COAP_MESSAGE_OPTION_PARAM_STRING_L(URI_QUERY, q, strlen(q)) };
    CHECK(!GG_CoapEndpoint_SendBlockwiseRequest(ep, GG_COAP_METHOD_GET, o, 3, NULL, BLOCK_SIZE, NULL,
                                                GG_CAST(hub, GG_CoapBlockwiseResponseListener), NULL));
}

static void hub_get_dump_opaque(GG_CoapEndpoint* ep, Hub* hub) {
    GG_CoapMessageOptionParam o[4] = { opt_path("sync"), opt_path("dump"),
        GG_COAP_MESSAGE_OPTION_PARAM_STRING_L(URI_QUERY, "event=a1b2c3d4e5f607", 20),
        GG_COAP_MESSAGE_OPTION_PARAM_STRING_L(URI_QUERY, "t=1781524800", 12) };
    CHECK(!GG_CoapEndpoint_SendBlockwiseRequest(ep, GG_COAP_METHOD_GET, o, 4, NULL, BLOCK_SIZE, NULL,
                                                GG_CAST(hub, GG_CoapBlockwiseResponseListener), NULL));
}

static void hub_put_response_opaque(GG_CoapEndpoint* ep, Hub* hub) {
    uint8_t body[OPAQUE_PUT_SIZE]; build_opaque(opaque_start + 1, OPAQUE_PUT_SIZE, body);
    /* req deliberately equals the dump's t value; event equals the dump's event */
    GG_CoapMessageOptionParam o[4] = { opt_path("sync"), opt_path("response"),
        GG_COAP_MESSAGE_OPTION_PARAM_STRING_L(URI_QUERY, "event=a1b2c3d4e5f607", 20),
        GG_COAP_MESSAGE_OPTION_PARAM_STRING_L(URI_QUERY, "req=1781524800", 14) };
    CHECK(!GG_CoapEndpoint_SendRequest(ep, GG_COAP_METHOD_PUT, o, 4, body, sizeof(body), NULL, GG_CAST(hub, GG_CoapResponseListener), NULL));
}

static int run_hub(int fd, FILE* log, int bootstrap) {
    CHECK(!GG_Module_Initialize());
    GG_Loop* loop = NULL; CHECK(!GG_Loop_Create(&loop)); CHECK(!GG_Loop_BindToCurrentThread(loop));
    Link link; link_init(&link, fd, log);
    Hub hub; memset(&hub, 0, sizeof(hub)); hub.bootstrap = bootstrap;
    synthetic_key(hub.primary, 0x10); synthetic_key(hub.secondary, 0xA0); synthetic_key(hub.bootstrap_key, 0x55);
    GG_SET_INTERFACE(&hub, Hub, GG_TlsKeyResolver);
    GG_SET_INTERFACE(&hub, Hub, GG_CoapRequestHandler);
    GG_SET_INTERFACE(&hub, Hub, GG_CoapResponseListener);
    GG_SET_INTERFACE(&hub, Hub, GG_CoapBlockwiseResponseListener);

    static const uint16_t ciphers[] = { GG_TLS_PSK_WITH_AES_128_CCM };
    GG_TlsServerOptions tls = { .base = { ciphers, 1 }, .key_resolver = GG_CAST(&hub, GG_TlsKeyResolver) };
    GG_StackElementGattlinkParameters gl = { .initial_max_fragment_size = GATTLINK_MTU };
    GG_StackBuilderParameters params[] = { { GG_STACK_ELEMENT_TYPE_DTLS_SERVER, &tls }, { GG_STACK_ELEMENT_TYPE_GATTLINK, &gl } };
    GG_Stack* stack = NULL;
    CHECK(!GG_StackBuilder_BuildStack("DSNG", params, 2, GG_STACK_ROLE_HUB, NULL, loop,
                                      GG_CAST(&link, GG_DataSource), GG_CAST(&link, GG_DataSink), &stack));
    GG_StackElementPortInfo top;
    CHECK(!GG_Stack_GetPortById(stack, GG_STACK_ELEMENT_ID_TOP, GG_STACK_PORT_ID_TOP, &top));
    GG_CoapEndpoint* ep = NULL;
    CHECK(!GG_CoapEndpoint_Create(GG_Loop_GetTimerScheduler(loop), top.sink, top.source, &ep));
    CHECK(!GG_CoapEndpoint_RegisterRequestHandler(ep, "sync/request", GG_COAP_REQUEST_HANDLER_FLAG_ALLOW_POST, GG_CAST(&hub, GG_CoapRequestHandler)));
    CHECK(!GG_Stack_Start(stack));

    int stage = 0; unsigned finished_at = 0;
    for (unsigned step = 0; step < 90000; step++) {
        uint32_t delay; CHECK(!GG_Loop_DoWork(loop, 0, &delay));
        link_pump(&link);
        if (dtls_in_session(stack)) {
            if (bootstrap) {
                if (stage == 0) {
                    GG_CoapMessageOptionParam o[1] = { opt_path("settings") };
                    CHECK(!GG_CoapEndpoint_SendRequest(ep, GG_COAP_METHOD_GET, o, 1, NULL, 0, NULL, GG_CAST(&hub, GG_CoapResponseListener), NULL));
                    stage = 1;
                } else if (hub.settings_done && !finished_at) finished_at = step;
            } else if (opaque_start) {
                if (stage == 0 && hub.request_seen) { hub_get_dump_opaque(ep, &hub); stage = 1; }
                else if (stage == 1 && hub.dumps_done == 1) { hub_put_response_opaque(ep, &hub); stage = 2; }
                else if (stage == 2 && hub.put_done && !finished_at) finished_at = step;
            } else if (stage == 0 && hub.request_seen) {
                hub_get_dump(ep, &hub, T0); stage = 1;
            } else if (stage == 1 && hub.dumps_done == 1) {
                /* ack the dump: {f1 varint = timestamp of the last record, f2 varint = 1} */
                uint8_t put[16]; size_t n = 0; put[n++] = 0x08; n += put_varint(put + n, last_timestamp(1));
                put[n++] = 0x10; put[n++] = 0x01;
                GG_CoapMessageOptionParam o[2] = { opt_path("sync"), opt_path("ack-synthetic") };
                CHECK(!GG_CoapEndpoint_SendRequest(ep, GG_COAP_METHOD_PUT, o, 2, put, n, NULL, GG_CAST(&hub, GG_CoapResponseListener), NULL));
                stage = 2;
            } else if (stage == 2 && hub.put_done) {
                hub_get_dump(ep, &hub, last_timestamp(1)); stage = 3;
            } else if (stage == 3 && hub.dumps_done == 2 && !finished_at) finished_at = step;
        }
        if (finished_at && step > finished_at + 700) break;   /* let the last Gattlink acks go out */
        usleep(1000);
    }
    CHECK(finished_at);
    GG_DataSource_SetDataSink(top.source, NULL); GG_CoapEndpoint_Destroy(ep);
    GG_Stack_Destroy(stack); GG_Loop_Destroy(loop);
    return 0;
}

int main(int argc, char** argv) {
    if (argc != 3 || (strcmp(argv[2], "main") && strcmp(argv[2], "bootstrap") && strncmp(argv[2], "opaque:", 7))) {
        fprintf(stderr, "usage: harness <log prefix> main|bootstrap|opaque:<first counter>\n"); return 2;
    }
    if (!strncmp(argv[2], "opaque:", 7)) opaque_start = (unsigned)atoi(argv[2] + 7);
    int bootstrap = !strcmp(argv[2], "bootstrap");
    alarm(120);
    clock_gettime(CLOCK_MONOTONIC, &base_time);
    int sockets[2]; CHECK(!socketpair(AF_UNIX, SOCK_DGRAM, 0, sockets));
    pid_t child = fork(); CHECK(child >= 0);
    char path[1024];
    if (child == 0) {
        close(sockets[0]);
        snprintf(path, sizeof(path), "%s.hub.log", argv[1]);
        FILE* log = fopen(path, "w"); CHECK(log);
        int rc = run_hub(sockets[1], log, bootstrap);
        fclose(log); _exit(rc);
    }
    close(sockets[1]);
    snprintf(path, sizeof(path), "%s.node.log", argv[1]);
    FILE* log = fopen(path, "w"); CHECK(log);
    int rc = run_node(sockets[0], log, bootstrap, child);
    fclose(log);
    if (rc == 0) puts(bootstrap ? "harness: bootstrap session ok" : opaque_start ? "harness: opaque session ok (1 dump, 1 response, 1 request)" : "harness: main session ok (2 dumps, 1 ack, 1 request)");
    return rc;
}
