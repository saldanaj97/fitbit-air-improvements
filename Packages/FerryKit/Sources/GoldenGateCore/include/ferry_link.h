/*
 * Ferry's bridge to the Golden Gate stack: Gattlink -> IPv4/UDP -> DTLS server -> CoAP.
 *
 * Derived from medpar/pebble Native/air_transport.h (MIT, Copyright (c) 2026 Mario (medpar)).
 * Changes: read-only route table, identity reporting, stack events and a refuse-all handoff
 * mode. Ferry's changes are MIT, Copyright (c) 2026 Juan Saldana. See THIRD_PARTY.md.
 *
 * All functions and callbacks run on the thread that called ferry_link_create (Ferry: the
 * main thread). Callbacks must copy byte buffers before returning and must not destroy the
 * link. Only one link exists at a time, because Golden Gate's IP stack is process-global.
 */
#ifndef FERRY_LINK_H
#define FERRY_LINK_H

#include <stddef.h>
#include <stdint.h>

typedef struct FerryLink FerryLink;

typedef enum {
    /** Resolves the band's identity against the two device keys. */
    FERRY_LINK_MODE_SESSION = 0,
    /** Refuses every identity, so the band's handshake fails and it resets the channel. */
    FERRY_LINK_MODE_REFUSE = 1,
} FerryLinkMode;

typedef enum {
    FERRY_LINK_EVENT_GATTLINK_READY = 1,
    FERRY_LINK_EVENT_GATTLINK_RESET = 2,
    FERRY_LINK_EVENT_TLS_STATE = 3,
} FerryLinkEvent;

/** The only requests the bridge can send. Both are CoAP GET with no payload. */
typedef enum {
    FERRY_LINK_ROUTE_LIVE_ACTIVITY = 0,
    FERRY_LINK_ROUTE_DEVICE_INFO = 1,
} FerryLinkRoute;

/** Returns 0 when accepted, 1 for temporary backpressure, -1 for failure. */
typedef int (*FerryLinkSend)(void* context, const uint8_t* bytes, size_t length);
/** The band's PSK identity as sent, and the slot it matched: 0 primary, 1 secondary, -1 none. */
typedef void (*FerryLinkIdentity)(void* context, const uint8_t* identity, size_t length, int slot);
/** A stack event (required). For FERRY_LINK_EVENT_TLS_STATE, `state` is 0 init, 1 handshake, 2 session,
 * 3 error, and `error` is Golden Gate's last error (0 when none). */
typedef void (*FerryLinkEventCallback)(void* context, int event, int state, int error);
/** A CoAP response: `code` is the CoAP code (class * 32 + detail), or a negative Golden Gate
 * error with no payload when the request failed. */
typedef void (*FerryLinkResponse)(void* context, int code, const uint8_t* bytes, size_t length);

typedef struct {
    FerryLinkSend send;
    FerryLinkIdentity identity;
    FerryLinkEventCallback event;
    FerryLinkResponse response;
} FerryLinkCallbacks;

/**
 * Creates a link. In session mode `ids` and `keys` (2 x 16 bytes, primary first) are copied
 * and erased on destroy; in refuse mode they must be NULL. Returns NULL on failure, including
 * when another link still exists.
 */
FerryLink* ferry_link_create(uint16_t mtu, FerryLinkMode mode, const uint32_t ids[2],
                             const uint8_t keys[32], FerryLinkCallbacks callbacks, void* context);
void ferry_link_destroy(FerryLink* link);
int ferry_link_start(FerryLink* link);
/** Feeds one notification from the band's tracker channel. */
int ferry_link_receive(FerryLink* link, const uint8_t* bytes, size_t length);
/** Tells the link that Core Bluetooth can accept more writes. */
void ferry_link_writable(FerryLink* link);
/** Pumps pending work; returns the next timer delay in ms (UINT32_MAX when none). */
int ferry_link_work(FerryLink* link, uint32_t* next_delay);
/** Drops every later outgoing packet. Used once the band has reset the channel. */
void ferry_link_mute(FerryLink* link);
/** Sends one GET. Only in session mode, after the handshake, one request at a time, no resend. */
int ferry_link_get(FerryLink* link, FerryLinkRoute route);

#endif
