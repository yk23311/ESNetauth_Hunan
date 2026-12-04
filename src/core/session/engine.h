#ifndef NA_ENGINE_H
#define NA_ENGINE_H

#include "log/log.h"
#include "net/flow.h"
#include "session/policy.h"

#define NA_KEEP_INTERVAL_MS 250000u
#define NA_STATE_INTERVAL_MS 10000u
#define NA_REAUTH_COOLDOWN_MS 30000u
#define NA_PROBE_TIMEOUT_RETRY_MS 2000u
#define NA_PROBE_STREAK_WARN 3u

typedef enum {
    NA_ENGINE_IDLE, NA_ENGINE_PROBING, NA_ENGINE_OPEN, NA_ENGINE_RETRY,
    NA_ENGINE_ONLINE, NA_ENGINE_MANUAL, NA_ENGINE_STOPPED
} na_engine_status_t;

typedef enum {
    NA_COMMAND_NONE, NA_COMMAND_CONNECT, NA_COMMAND_DISCONNECT, NA_COMMAND_REAUTH, NA_COMMAND_STOP
} na_command_t;

typedef enum { NA_TERM_NONE, NA_TERM_CONFIRMED, NA_TERM_UNCONFIRMED } na_term_status_t;

typedef void (*na_engine_log_fn)(void* ctx, na_log_level_t level, const char* message);
typedef struct {
    na_flow_t flow;
    na_url_t probe;
    na_link_t probe_link;
    bool probe_link_known;
    na_engine_log_fn log;
    void* log_ctx;
    na_engine_status_t status;
    na_command_t pending;
    na_term_status_t term_status;
    bool logout_store_delete_failed;
    bool restore_skip_reported;
    na_exchange_t last_keep;
    na_exchange_t last_state;
    na_portal_state_t last_probe;
    na_portal_t last_portal;
    uint64_t probe_at_ms;
    uint64_t generation;
    uint64_t keep_due_ms;
    uint64_t state_due_ms;
    uint64_t probe_due_ms;
    unsigned retry_index;
    bool probe_seen;
    bool probe_after_ip_change;
    na_session_t session;
    struct na_facts facts;
    uint64_t status_due_ms;
    uint64_t session_started_ms;
    uint64_t last_keep_ok_ms;
    uint64_t last_state_ok_ms;
    uint64_t reported_probe_at_ms;
    na_portal_state_t reported_probe;
    na_login_result_t last_login_failure;
    unsigned login_progress;
    unsigned probe_fail_streak;
    unsigned probe_timeout_streak;
    uint64_t probe_fallback_generation;
    bool probe_reported;
    bool probe_binding_failure_reported;
    bool probe_fallback_reported;
    bool keep_ok_seen;
    bool state_ok_seen;
    bool login_ok_seen;
    bool credentials_warned;
    bool login_failure_reported;
    bool fallback_reported;
    bool heartbeat_failed;
    bool state_was_alive;
    bool recovering;
} na_engine_t;

/* Flow dependencies must stay valid. Call command and step from the same owner thread. */
void na_engine_init(na_engine_t* engine, const na_flow_t* flow, const na_url_t* probe,
                    na_engine_log_fn log, void* log_ctx);
void na_engine_command(na_engine_t* engine, na_command_t command);
/* Manual restore may use an older ticket, but also requires an exact current interface. */
bool na_engine_restore_session(na_engine_t* engine, bool manual, na_session_t* session);
void na_engine_finish_force_logout(na_engine_t* engine, const na_session_t* session, na_exchange_t reply);
/* Synchronously tries term at most twice for a session with a ticket. */
na_exchange_t na_engine_force_logout(na_engine_t* engine, const na_session_t* session);
na_portal_state_t na_engine_probe(const na_engine_t* engine, uint32_t timeout_ms, na_portal_t* out);
bool na_engine_session_live(const na_engine_t* engine);
uint32_t na_engine_probe_retry_delay_ms(const na_engine_t* engine, na_portal_state_t state);
/* Observes a probe for feedback independently of the scheduler's probe snapshot. */
void na_engine_report_probe(na_engine_t* engine, na_portal_state_t state, uint64_t now);
void na_engine_report_probe_result(na_engine_t* engine, na_portal_state_t state,
                                   const na_portal_t* portal, uint64_t now);
/* May also run inside a transport wait callback. Does not advance the session. */
void na_engine_report_status(na_engine_t* engine);
/* Executes due work and returns the next absolute deadline, or UINT64_MAX to wait for a command. */
uint64_t na_engine_step(na_engine_t* engine);

#endif
