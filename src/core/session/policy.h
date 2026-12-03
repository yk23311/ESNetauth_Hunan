#ifndef NA_POLICY_H
#define NA_POLICY_H

#include <stdbool.h>
#include <stdint.h>

typedef enum {
    NA_ACTION_WAIT, NA_ACTION_LOGIN, NA_ACTION_HEARTBEAT, NA_ACTION_LOGOUT, NA_ACTION_REAUTH
} na_action_t;

struct na_facts {
    bool enabled;
    bool online;
    bool logout_requested;
    bool login_due;
    bool heartbeat_due;
    bool reauth_exhausted;
    uint64_t now_ms;
    uint64_t reauth_after_ms;
    uint64_t cooldown_until_ms;
    uint64_t session_generation;
    /* An observation ID is positive and strictly increases within its generation. */
    uint64_t state_observation;
    uint64_t previous_state_observation;
    uint64_t state_generation;
    uint64_t previous_state_generation;
    int state_code;
    int previous_state_code;
};

na_action_t na_policy_decide(const struct na_facts* f);
/* retry_index starts at zero. A return of zero means the retry budget is exhausted. */
uint32_t na_auth_retry_delay_ms(unsigned retry_index);

#endif
