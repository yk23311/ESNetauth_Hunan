#include "session/policy.h"
#include "protocol/protocol.h"

na_action_t na_policy_decide(const struct na_facts* f)
{
    if (f == NULL) return NA_ACTION_WAIT;
    if (f->logout_requested || !f->enabled) {
        return f->online ? NA_ACTION_LOGOUT : NA_ACTION_WAIT;
    }
    if (!f->online) {
        return f->login_due && !f->reauth_exhausted && f->now_ms >= f->cooldown_until_ms
            ? NA_ACTION_LOGIN : NA_ACTION_WAIT;
    }
    if (f->heartbeat_due) return NA_ACTION_HEARTBEAT;

    if (!f->reauth_exhausted && f->now_ms >= f->reauth_after_ms && f->now_ms >= f->cooldown_until_ms &&
        f->state_code == NA_TERM_ALREADY_LOGGED_OUT && f->previous_state_code == NA_TERM_ALREADY_LOGGED_OUT &&
        f->state_generation == f->session_generation && f->previous_state_generation == f->session_generation &&
        f->previous_state_observation > 0 && f->state_observation > f->previous_state_observation) {
        return NA_ACTION_REAUTH;
    }
    return NA_ACTION_WAIT;
}

uint32_t na_auth_retry_delay_ms(unsigned retry_index)
{
    static const uint32_t delays[] = {5000, 15000, 30000, 60000};
    return retry_index < sizeof(delays) / sizeof(*delays) ? delays[retry_index] : 0;
}
