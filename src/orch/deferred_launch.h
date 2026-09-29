#ifndef ORCH_DEFERRED_LAUNCH_H
#define ORCH_DEFERRED_LAUNCH_H

#include <stdbool.h>
#include <stdint.h>

/* The request object and its vectors may be temporary: submission copies
 * metadata and strings. Image bytes remain BORROWED, including during retries.
 * This interface does not reserve the shared staging buffer; another writer
 * can invalidate those bytes. Resolving that lifetime needs a staging lease
 * or an owned image, not an assumption that the next idle pass runs first. */
typedef struct {
	const void *bytes;
	unsigned long size;
	const char *const *argv;
	const char *const *envp;
	uint32_t session;
	uint8_t euid_root;
} orch_launch_image_t;

/* Single-threaded submission. Doom coalesces requests; Python, apt and heavy
 * retain the latest request. APK retains up to four snapshots in FIFO order.
 * These are the existing admission policies, not completion notifications.
 * Vector capacities/refusal behavior are documented in README.md. */
void orch_launch_request_doom(void);
void orch_launch_request_python(const char *const argv[]);
void orch_launch_request_apt(
    const char *const argv[], uint32_t session, bool as_root);
void orch_launch_request_apk(const char *const argv[], uint32_t session);
void orch_launch_request_heavy(const orch_launch_image_t *request);

/* One idle pass, in Doom/Python/apt/APK/heavy order. Clear each pending flag
 * before attempting its launch, allowing APK/heavy to rearm their retries.
 * Uses the current shell policy and connection availability; does not receive
 * IPC or enter a nested fault loop. Normal reap still owns process teardown. */
void orch_launch_poll(bool trusted_egress, bool ssh_active);

#endif
