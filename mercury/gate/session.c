/* SPDX-License-Identifier: MIT */
#include "session.h"

static bool same_key(const session_t *s, const session_event_t *e)
{
    if (s->key_len != e->key_len) return false;
    for (uint32_t i = 0; i < s->key_len; i++) {
        if (s->key[i] != e->key[i]) return false;
    }
    return true;
}

static bool applies(const session_rule_t *r, const session_t *s, const session_event_t *e)
{
    if (r->state != s->state) return false;
    if (r->event != SESSION_ANY && r->event != e->event) return false;
    if ((r->conditions & SESSION_IF_SAME_TAG) && s->tag != e->tag) return false;
    if ((r->conditions & SESSION_IF_SAME_KEY) && !same_key(s, e)) return false;
    return true;
}

static void remember(session_t *s, const session_event_t *e)
{
    s->tag = e->tag;
    s->key_len = e->key_len;
    for (uint32_t i = 0; i < e->key_len; i++) {
        s->key[i] = e->key[i];
    }
}

bool session_step(const session_machine_t *m, session_t *s, const session_event_t *e)
{
    if (e->key_len > SESSION_KEY_MAX) {         /* no entra en lo que se puede recordar ni comparar */
        s->state = 0;
        return false;
    }
    for (unsigned i = 0; i < m->nrules; i++) {
        const session_rule_t *r = &m->rules[i];
        if (!applies(r, s, e)) continue;
        if (r->action == SESSION_REMEMBER) {
            remember(s, e);
        }
        s->state = r->next;
        return r->action != SESSION_REFUSE;
    }
    s->state = 0;
    return false;
}
