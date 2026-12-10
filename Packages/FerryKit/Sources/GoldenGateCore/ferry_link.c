/*
 * Derived from medpar/pebble Native/air_transport.c (MIT, Copyright (c) 2026 Mario (medpar)).
 * Ferry's changes are MIT, Copyright (c) 2026 Juan Saldana. See THIRD_PARTY.md.
 *
 * Read-only by construction: the only requests it can send are GET /liveactivity and
 * GET /device/info. It registers no CoAP request handlers, so Golden Gate answers every
 * request the band starts (POST /events, /eventsSecure, /sync/request, /aspen/info) with
 * 4.04 Not Found. It never sends the Observe option, and requests are never resent.
 */
#include "ferry_link.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#include "xp/coap/gg_coap.h"
#include "xp/common/gg_common.h"
#include "xp/common/gg_events.h"
#include "xp/common/gg_io.h"
#include "xp/gattlink/gg_gattlink_generic_client.h"
#include "xp/loop/gg_loop.h"
#include "xp/module/gg_module.h"
#include "xp/stack_builder/gg_stack_builder.h"
#include "xp/tls/gg_tls.h"

#define FERRY_LINK_KEY_SIZE 16
#define FERRY_LINK_IDENTITY_SIZE 20
#define FERRY_LINK_MAX_PAYLOAD 4096
#define FERRY_LINK_MAX_PACKET 512

/* Golden Gate's NIP interface is process-global: one link at a time. */
static atomic_flag link_in_use = ATOMIC_FLAG_INIT;

struct FerryLink {
    GG_IMPLEMENTS(GG_DataSource);
    GG_IMPLEMENTS(GG_DataSink);
    GG_IMPLEMENTS(GG_TlsKeyResolver);
    GG_IMPLEMENTS(GG_CoapResponseListener);
    GG_IMPLEMENTS(GG_EventListener);
    GG_Loop* loop;
    GG_Stack* stack;
    GG_CoapEndpoint* coap;
    GG_DataSink* incoming;
    GG_DataSource* top_source;
    GG_DataSinkListener* writable;
    GG_CoapRequestHandle request;
    FerryLinkMode mode;
    uint32_t ids[2];
    uint8_t keys[2 * FERRY_LINK_KEY_SIZE];
    uint16_t mtu;
    int requesting;
    int muted;
    int gattlink_open;
    FerryLinkCallbacks callbacks;
    void* context;
};

static GG_Result set_data_sink(GG_DataSource* _self, GG_DataSink* sink) {
    FerryLink* self = GG_SELF(FerryLink, GG_DataSource);
    self->incoming = sink;
    return GG_SUCCESS;
}

static GG_Result put_data(GG_DataSink* _self, GG_Buffer* buffer, const GG_BufferMetadata* metadata) {
    (void)metadata;
    FerryLink* self = GG_SELF(FerryLink, GG_DataSink);
    /* After the band resets the channel, stay silent so Google Health alone resynchronizes. */
    if (self->muted) return GG_SUCCESS;
    size_t size = GG_Buffer_GetDataSize(buffer);
    if (size > self->mtu) return GG_ERROR_NOT_ENOUGH_SPACE;
    int result = self->callbacks.send(self->context, GG_Buffer_GetData(buffer), size);
    return result == 0 ? GG_SUCCESS : result == 1 ? GG_ERROR_WOULD_BLOCK : GG_ERROR_INVALID_STATE;
}

static GG_Result set_listener(GG_DataSink* _self, GG_DataSinkListener* listener) {
    FerryLink* self = GG_SELF(FerryLink, GG_DataSink);
    self->writable = listener;
    return GG_SUCCESS;
}

static int hex_digit(uint8_t byte) {
    if (byte >= '0' && byte <= '9') return byte - '0';
    if (byte >= 'a' && byte <= 'f') return byte - 'a' + 10;
    if (byte >= 'A' && byte <= 'F') return byte - 'A' + 10;
    return -1;
}

/* Parses the key ID out of `MD-<key ID, 8 hex>-<expiry, 8 hex>`; returns 0 on success. */
static int parse_key_id(const uint8_t* identity, size_t length, uint32_t* id) {
    if (length != FERRY_LINK_IDENTITY_SIZE || memcmp(identity, "MD-", 3) || identity[11] != '-') return -1;
    uint32_t value = 0;
    for (size_t i = 3; i < FERRY_LINK_IDENTITY_SIZE; ++i) {
        if (i == 11) continue;
        int digit = hex_digit(identity[i]);
        if (digit < 0) return -1;
        if (i < 11) value = (value << 4) | (uint32_t)digit;
    }
    *id = value;
    return 0;
}

static GG_Result resolve_key(GG_TlsKeyResolver* _self, const uint8_t* identity, size_t length,
                             uint8_t* key, size_t* key_size) {
    FerryLink* self = GG_SELF(FerryLink, GG_TlsKeyResolver);
    int slot = -1;
    uint32_t id = 0;
    if (self->mode == FERRY_LINK_MODE_SESSION && parse_key_id(identity, length, &id) == 0) {
        for (int i = 0; i < 2; ++i) {
            if (self->ids[i] == id) { slot = i; break; }
        }
    }
    if (self->callbacks.identity) self->callbacks.identity(self->context, identity, length, slot);
    if (slot < 0) return GG_ERROR_NO_SUCH_ITEM;
    if (*key_size < FERRY_LINK_KEY_SIZE) {
        *key_size = FERRY_LINK_KEY_SIZE;
        return GG_ERROR_NOT_ENOUGH_SPACE;
    }
    memcpy(key, self->keys + (size_t)slot * FERRY_LINK_KEY_SIZE, FERRY_LINK_KEY_SIZE);
    *key_size = FERRY_LINK_KEY_SIZE;
    return GG_SUCCESS;
}

static void on_ack(GG_CoapResponseListener* _self) { (void)_self; }

static void on_error(GG_CoapResponseListener* _self, GG_Result error, const char* message) {
    (void)message;
    FerryLink* self = GG_SELF(FerryLink, GG_CoapResponseListener);
    self->requesting = 0;
    self->request = 0;
    self->callbacks.response(self->context, error < 0 ? error : GG_FAILURE, NULL, 0);
}

static void on_response(GG_CoapResponseListener* _self, GG_CoapMessage* message) {
    FerryLink* self = GG_SELF(FerryLink, GG_CoapResponseListener);
    self->requesting = 0;
    self->request = 0;
    GG_CoapMessageOption block;
    /* No blockwise transfers: Ferry's two routes fit in one message. */
    if (GG_CoapMessage_GetPayloadSize(message) > FERRY_LINK_MAX_PAYLOAD ||
        GG_SUCCEEDED(GG_CoapMessage_GetOption(message, GG_COAP_MESSAGE_OPTION_BLOCK2, &block, 0))) {
        self->callbacks.response(self->context, GG_ERROR_NOT_SUPPORTED, NULL, 0);
        return;
    }
    self->callbacks.response(self->context, GG_CoapMessage_GetCode(message), GG_CoapMessage_GetPayload(message),
                             GG_CoapMessage_GetPayloadSize(message));
}

static void on_event(GG_EventListener* _self, const GG_Event* event) {
    FerryLink* self = GG_SELF(FerryLink, GG_EventListener);
    if (event->type != GG_EVENT_TYPE_STACK_EVENT_FORWARD) return;
    const GG_Event* forwarded = ((const GG_StackForwardEvent*)event)->forwarded;
    switch (forwarded->type) {
        case GG_EVENT_TYPE_GATTLINK_SESSION_READY:
            self->gattlink_open = 1;
            self->callbacks.event(self->context, FERRY_LINK_EVENT_GATTLINK_READY, 0, 0);
            break;
        case GG_EVENT_TYPE_GATTLINK_SESSION_RESET:
            /* In the handoff, the band's reset after this stack's own session opened means it
             * gave up the channel. Go silent right here, so nothing queued later reaches it. */
            if (self->mode == FERRY_LINK_MODE_REFUSE && self->gattlink_open) self->muted = 1;
            self->gattlink_open = 0;
            self->callbacks.event(self->context, FERRY_LINK_EVENT_GATTLINK_RESET, 0, 0);
            break;
        case GG_EVENT_TYPE_TLS_STATE_CHANGE: {
            GG_DtlsProtocolStatus status;
            GG_DtlsProtocol_GetStatus((GG_DtlsProtocol*)forwarded->source, &status);
            self->callbacks.event(self->context, FERRY_LINK_EVENT_TLS_STATE, (int)status.state, status.last_error);
            break;
        }
        default:
            break;
    }
}

GG_IMPLEMENT_INTERFACE(FerryLink, GG_DataSource){set_data_sink};
GG_IMPLEMENT_INTERFACE(FerryLink, GG_DataSink){put_data, set_listener};
GG_IMPLEMENT_INTERFACE(FerryLink, GG_TlsKeyResolver){resolve_key};
GG_IMPLEMENT_INTERFACE(FerryLink, GG_CoapResponseListener){on_ack, on_error, on_response};
GG_IMPLEMENT_INTERFACE(FerryLink, GG_EventListener){on_event};

FerryLink* ferry_link_create(uint16_t mtu, FerryLinkMode mode, const uint32_t ids[2],
                             const uint8_t keys[32], FerryLinkCallbacks callbacks, void* context) {
    if (!callbacks.send || !callbacks.response || !callbacks.event || mtu < 20 || mtu > FERRY_LINK_MAX_PACKET) return NULL;
    if (mode == FERRY_LINK_MODE_SESSION && (!ids || !keys || ids[0] == ids[1])) return NULL;
    if (mode == FERRY_LINK_MODE_REFUSE && (ids || keys)) return NULL;
    if (mode != FERRY_LINK_MODE_SESSION && mode != FERRY_LINK_MODE_REFUSE) return NULL;
    if (atomic_flag_test_and_set(&link_in_use)) return NULL;
    if (GG_FAILED(GG_Module_Initialize())) {
        atomic_flag_clear(&link_in_use);
        return NULL;
    }
    FerryLink* self = calloc(1, sizeof(*self));
    if (!self) {
        atomic_flag_clear(&link_in_use);
        return NULL;
    }
    self->mode = mode;
    if (mode == FERRY_LINK_MODE_SESSION) {
        memcpy(self->ids, ids, sizeof(self->ids));
        memcpy(self->keys, keys, sizeof(self->keys));
    }
    self->mtu = mtu;
    self->callbacks = callbacks;
    self->context = context;
    GG_SET_INTERFACE(self, FerryLink, GG_DataSource);
    GG_SET_INTERFACE(self, FerryLink, GG_DataSink);
    GG_SET_INTERFACE(self, FerryLink, GG_TlsKeyResolver);
    GG_SET_INTERFACE(self, FerryLink, GG_CoapResponseListener);
    GG_SET_INTERFACE(self, FerryLink, GG_EventListener);

    if (GG_FAILED(GG_Loop_Create(&self->loop)) || GG_FAILED(GG_Loop_BindToCurrentThread(self->loop))) goto fail;
    /* Offer only the suite Google Health negotiates with the band. */
    static const uint16_t ciphers[] = {GG_TLS_PSK_WITH_AES_128_CCM};
    GG_TlsServerOptions tls = {.base = {ciphers, 1}, .key_resolver = GG_CAST(self, GG_TlsKeyResolver)};
    GG_StackElementGattlinkParameters gattlink = {.initial_max_fragment_size = mtu};
    GG_StackBuilderParameters parameters[] = {
        {GG_STACK_ELEMENT_TYPE_DTLS_SERVER, &tls},
        {GG_STACK_ELEMENT_TYPE_GATTLINK, &gattlink},
    };
    if (GG_FAILED(GG_StackBuilder_BuildStack("DSNG", parameters, 2, GG_STACK_ROLE_HUB, NULL, self->loop,
                                             GG_CAST(self, GG_DataSource), GG_CAST(self, GG_DataSink),
                                             &self->stack)))
        goto fail;
    GG_EventEmitter_SetListener(GG_Stack_AsEventEmitter(self->stack), GG_CAST(self, GG_EventListener));
    if (mode == FERRY_LINK_MODE_SESSION) {
        GG_StackElementPortInfo top;
        if (GG_FAILED(GG_Stack_GetPortById(self->stack, GG_STACK_ELEMENT_ID_TOP, GG_STACK_PORT_ID_TOP, &top)))
            goto fail;
        self->top_source = top.source;
        /* No request handlers are registered: every request from the band gets 4.04. */
        if (GG_FAILED(GG_CoapEndpoint_Create(GG_Loop_GetTimerScheduler(self->loop), top.sink, top.source,
                                             &self->coap)))
            goto fail;
    }
    return self;
fail:
    ferry_link_destroy(self);
    return NULL;
}

void ferry_link_destroy(FerryLink* self) {
    if (!self) return;
    if (self->stack) GG_EventEmitter_SetListener(GG_Stack_AsEventEmitter(self->stack), NULL);
    if (self->top_source) GG_DataSource_SetDataSink(self->top_source, NULL);
    if (self->coap) GG_CoapEndpoint_Destroy(self->coap);
    if (self->stack) GG_Stack_Destroy(self->stack);
    if (self->loop) GG_Loop_Destroy(self->loop);
    volatile uint8_t* erase = self->keys;
    for (size_t i = 0; i < sizeof(self->keys); ++i) erase[i] = 0;
    free(self);
    atomic_flag_clear(&link_in_use);
}

int ferry_link_start(FerryLink* self) {
    return self ? GG_Stack_Start(self->stack) : GG_ERROR_INVALID_PARAMETERS;
}

int ferry_link_receive(FerryLink* self, const uint8_t* data, size_t length) {
    if (!self || !self->incoming || !data || !length || length > FERRY_LINK_MAX_PACKET)
        return GG_ERROR_INVALID_PARAMETERS;
    GG_DynamicBuffer* buffer = NULL;
    GG_Result result = GG_DynamicBuffer_Create(length, &buffer);
    if (GG_FAILED(result)) return result;
    result = GG_DynamicBuffer_SetData(buffer, data, length);
    if (GG_SUCCEEDED(result)) result = GG_DataSink_PutData(self->incoming, GG_DynamicBuffer_AsBuffer(buffer), NULL);
    GG_DynamicBuffer_Release(buffer);
    return result;
}

void ferry_link_writable(FerryLink* self) {
    if (self && self->writable) GG_DataSinkListener_OnCanPut(self->writable);
}

int ferry_link_work(FerryLink* self, uint32_t* next_delay) {
    if (!self || !next_delay) return GG_ERROR_INVALID_PARAMETERS;
    return GG_Loop_DoWork(self->loop, 0, next_delay);
}

void ferry_link_mute(FerryLink* self) {
    if (self) self->muted = 1;
}

int ferry_link_get(FerryLink* self, FerryLinkRoute route) {
    if (!self || !self->coap || self->requesting || self->muted) return GG_ERROR_INVALID_STATE;
    GG_DtlsProtocolStatus status;
    if (GG_FAILED(GG_Stack_GetDtlsProtocolStatus(self->stack, &status)) || status.state != GG_TLS_STATE_SESSION)
        return GG_ERROR_INVALID_STATE;
    const char* first;
    const char* second = NULL;
    switch (route) {
        case FERRY_LINK_ROUTE_LIVE_ACTIVITY: first = "liveactivity"; break;
        case FERRY_LINK_ROUTE_DEVICE_INFO: first = "device"; second = "info"; break;
        default: return GG_ERROR_INVALID_PARAMETERS;
    }
    GG_CoapMessageOptionParam options[2] = {
        {.option = {.number = GG_COAP_MESSAGE_OPTION_URI_PATH,
                    .type = GG_COAP_MESSAGE_OPTION_TYPE_STRING,
                    .value.string = {first, strlen(first)}}},
        {.option = {.number = GG_COAP_MESSAGE_OPTION_URI_PATH,
                    .type = GG_COAP_MESSAGE_OPTION_TYPE_STRING,
                    .value.string = {second, second ? strlen(second) : 0}}},
    };
    GG_CoapClientParameters policy = {.ack_timeout = 5000, .max_resend_count = 0};
    self->requesting = 1;
    GG_Result result = GG_CoapEndpoint_SendRequest(self->coap, GG_COAP_METHOD_GET, options, second ? 2 : 1, NULL, 0,
                                                   &policy, GG_CAST(self, GG_CoapResponseListener), &self->request);
    if (GG_FAILED(result)) self->requesting = 0;
    return result;
}
