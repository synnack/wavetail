#ifndef WAVETAIL_AGENT_BUS_H
#define WAVETAIL_AGENT_BUS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pb.h"

/*
 * Non-blocking client for the controller's framed mTLS agent bus
 * (controller/src/agent_bus.rs). One connection per controller is kept
 * open; requests are multiplexed by id and responses are delivered from
 * uloop callbacks. No call blocks the agent main loop.
 *
 * The bus client takes ownership of `ctx` and always frees it after
 * invoking `cb` (or on immediate failure). Callers must pass malloc'd
 * context or NULL.
 */
typedef void (*agent_bus_cb_t)(void *ctx, bool ok, const char *status,
			       const char *body, size_t body_len);
typedef bool (*agent_bus_push_cb_t)(const char *path, uint32_t body_format,
				    const char *body, size_t body_len);

void agent_bus_set_push_handler(agent_bus_push_cb_t cb);
void agent_bus_init(int idx, const char *host, int port,
		    const char *cert, const char *key, const char *ca,
		    const char *ap_name);
/* Initialize a bounded pool of persistent connections for one controller.
 * Spreading requests over the pool prevents one lost TCP segment from
 * head-of-line blocking unrelated EAP/auth traffic. */
void agent_bus_init_pool(int controller_idx, const char *host, int port,
			 const char *cert, const char *key, const char *ca,
			 const char *ap_name);
bool agent_bus_request(const char *method, const char *path,
		       const char *body, size_t body_len,
		       agent_bus_cb_t cb, void *ctx);
bool agent_bus_request_to(int idx, const char *method, const char *path,
			  const char *body, size_t body_len,
			  agent_bus_cb_t cb, void *ctx);
/* Typed protobuf body (body_format=1). `msg` is encoded with `fields`. */
bool agent_bus_request_pb(const char *method, const char *path,
			  const void *msg, const pb_msgdesc_t *fields,
			  agent_bus_cb_t cb, void *ctx);
bool agent_bus_request_pb_to(int idx, const char *method, const char *path,
			     const void *msg, const pb_msgdesc_t *fields,
			     agent_bus_cb_t cb, void *ctx);
bool agent_bus_ready(void);
bool agent_bus_ready_to(int idx);

#endif
