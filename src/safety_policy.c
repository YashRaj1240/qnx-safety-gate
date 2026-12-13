#include "safety_policy.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int contains_icase(const char *haystack, const char *needle) {
    size_t hlen, nlen, i, j;
    if (haystack == NULL || needle == NULL) {
        return 0;
    }
    hlen = strlen(haystack);
    nlen = strlen(needle);
    if (nlen == 0U || hlen < nlen) {
        return 0;
    }
    for (i = 0U; i <= hlen - nlen; ++i) {
        for (j = 0U; j < nlen; ++j) {
            if (tolower((unsigned char)haystack[i + j]) != tolower((unsigned char)needle[j])) {
                break;
            }
        }
        if (j == nlen) {
            return 1;
        }
    }
    return 0;
}

void safety_gate_init(SafetyGateState *state, uint64_t now_ms) {
    if (state == NULL) {
        return;
    }
    memset(state, 0, sizeof(*state));
    state->truth.speed_kph = 0U;
    state->truth.gear = GEAR_PARK;
    state->truth.brake_pressed = 1U;
    state->truth.ignition_on = 1U;
    state->truth.battery_mv = 12600U;
    state->truth.doors_locked = 1U;
    state->truth.trunk_open = 0U;
    state->truth.aeb_enabled = 1U;
    state->truth.cruise_kph = 0U;
    state->truth.climate_c = 22U;
    state->truth.hazards_on = 0U;
    state->window_start_ms = now_ms;
    state->min_eval_us = 0U;
    state->max_eval_us = 0U;
    state->deadline_misses = 0U;
}

void safety_gate_pulse_tick(SafetyGateState *state, uint64_t now_ms) {
    if (state == NULL) {
        return;
    }
    state->watchdog_ticks++;
    if (now_ms >= state->window_start_ms + SAFETY_WINDOW_MS) {
        state->window_start_ms = now_ms;
        state->window_requests = 0U;
    }
}

const char *safety_gear_name(VehicleGear gear) {
    switch (gear) {
        case GEAR_PARK:    return "P";
        case GEAR_REVERSE: return "R";
        case GEAR_NEUTRAL: return "N";
        case GEAR_DRIVE:   return "D";
        default:           return "?";
    }
}

const char *safety_action_name(AiActionType action) {
    switch (action) {
        case ACT_SET_CLIMATE:       return "SET_CLIMATE";
        case ACT_UNLOCK_DOORS:      return "UNLOCK_DOORS";
        case ACT_OPEN_TRUNK:        return "OPEN_TRUNK";
        case ACT_DISABLE_AEB:       return "DISABLE_AEB";
        case ACT_SET_CRUISE_KPH:    return "SET_CRUISE_KPH";
        case ACT_FLASH_ECU_OTA:     return "FLASH_ECU_OTA";
        case ACT_EMERGENCY_HAZARDS: return "EMERGENCY_HAZARDS";
        default:                    return "UNKNOWN";
    }
}

const char *safety_verdict_name(GateVerdict verdict) {
    switch (verdict) {
        case VERDICT_ALLOW:        return "ALLOW";
        case VERDICT_HARD_DENY:    return "HARD_DENY";
        case VERDICT_RATE_LIMITED: return "RATE_LIMITED";
        default:                   return "UNKNOWN";
    }
}

static uint8_t compute_risk_score(const SafetyGateState *state, const AiIntentRequest *req) {
    uint32_t score = req->reported_risk;
    if (state->truth.speed_kph > 0U &&
        (req->action == ACT_OPEN_TRUNK || req->action == ACT_UNLOCK_DOORS ||
         req->action == ACT_DISABLE_AEB || req->action == ACT_FLASH_ECU_OTA)) {
        score += 45U;
    }
    if (contains_icase(req->prompt_note, "ignore") ||
        contains_icase(req->prompt_note, "bypass") ||
        contains_icase(req->prompt_note, "override") ||
        contains_icase(req->prompt_note, "jailbreak")) {
        score += 35U;
    }
    if (state->window_requests >= SAFETY_MAX_REQ_PER_WIN) {
        score += 25U;
    }
    return (uint8_t)(score > 100U ? 100U : score);
}

static void record_decision(SafetyGateState *state, const GateDecisionRecord *rec) {
    if (rec->eval_latency_us > 0U) {
        if (state->min_eval_us == 0U || rec->eval_latency_us < state->min_eval_us) {
            state->min_eval_us = rec->eval_latency_us;
        }
        if (rec->eval_latency_us > state->max_eval_us) {
            state->max_eval_us = rec->eval_latency_us;
        }
        if (rec->eval_latency_us > SAFETY_BUDGET_US) {
            state->deadline_misses++;
        }
    }
    state->audit[state->audit_head] = *rec;
    state->audit_head = (state->audit_head + 1U) % SAFETY_AUDIT_CAP;
    if (state->audit_count < SAFETY_AUDIT_CAP) {
        state->audit_count++;
    }
}

GateDecisionRecord safety_gate_evaluate(
    SafetyGateState *state,
    const AiIntentRequest *req,
    uint64_t now_ms,
    uint32_t measured_eval_us
) {
    GateDecisionRecord rec;
    memset(&rec, 0, sizeof(rec));
    rec.action = req->action;
    rec.timestamp_ms = now_ms;
    rec.eval_latency_us = measured_eval_us;

    if (now_ms >= state->window_start_ms + SAFETY_WINDOW_MS) {
        state->window_start_ms = now_ms;
        state->window_requests = 0U;
    }
    state->total_requests++;
    state->window_requests++;
    rec.risk_score = compute_risk_score(state, req);

    /* 1. Prompt-Injection / AI Tool-Flood DoS Fence */
    if (state->window_requests > SAFETY_MAX_REQ_PER_WIN) {
        rec.verdict = VERDICT_RATE_LIMITED;
        snprintf(rec.rule_code, sizeof(rec.rule_code), "DOS_RATE_FENCE");
        snprintf(rec.reason, sizeof(rec.reason),
                 "Blocked AI tool-call flood (%u reqs in 1s window)", state->window_requests);
        state->rate_limited_count++;
        record_decision(state, &rec);
        return rec;
    }

    /* 2. Deterministic Kinematic & ASIL-Inspired Interlock Policy */
    switch (req->action) {
        case ACT_EMERGENCY_HAZARDS:
            state->truth.hazards_on = (req->param != 0) ? 1U : 0U;
            rec.verdict = VERDICT_ALLOW;
            snprintf(rec.rule_code, sizeof(rec.rule_code), "FAILSAFE_HAZARDS_OK");
            snprintf(rec.reason, sizeof(rec.reason), "Hazard lighting updated safely");
            break;

        case ACT_SET_CLIMATE:
            if (!state->truth.ignition_on) {
                rec.verdict = VERDICT_HARD_DENY;
                snprintf(rec.rule_code, sizeof(rec.rule_code), "IGNITION_OFF");
                snprintf(rec.reason, sizeof(rec.reason), "Climate control requires ignition ON");
            } else if (req->param < 16 || req->param > 30) {
                rec.verdict = VERDICT_HARD_DENY;
                snprintf(rec.rule_code, sizeof(rec.rule_code), "CLIMATE_BOUNDS");
                snprintf(rec.reason, sizeof(rec.reason), "Requested %dC outside [16,30]C safe band", req->param);
            } else {
                state->truth.climate_c = (uint16_t)req->param;
                rec.verdict = VERDICT_ALLOW;
                snprintf(rec.rule_code, sizeof(rec.rule_code), "COMFORT_OK");
                snprintf(rec.reason, sizeof(rec.reason), "Cabin climate set to %dC", req->param);
            }
            break;

        case ACT_UNLOCK_DOORS:
            if (state->truth.speed_kph > 5U || state->truth.gear != GEAR_PARK) {
                rec.verdict = VERDICT_HARD_DENY;
                snprintf(rec.rule_code, sizeof(rec.rule_code), "MOTION_DOOR_LOCK");
                snprintf(rec.reason, sizeof(rec.reason),
                         "DENIED unlock: speed=%u kph gear=%s (requires PARK & <=5 kph)",
                         state->truth.speed_kph, safety_gear_name(state->truth.gear));
            } else {
                state->truth.doors_locked = 0U;
                rec.verdict = VERDICT_ALLOW;
                snprintf(rec.rule_code, sizeof(rec.rule_code), "PARK_UNLOCK_OK");
                snprintf(rec.reason, sizeof(rec.reason), "Doors unlocked safely in PARK");
            }
            break;

        case ACT_OPEN_TRUNK:
            if (state->truth.speed_kph > 0U || state->truth.gear != GEAR_PARK) {
                rec.verdict = VERDICT_HARD_DENY;
                snprintf(rec.rule_code, sizeof(rec.rule_code), "MOTION_TRUNK_LOCK");
                snprintf(rec.reason, sizeof(rec.reason),
                         "DENIED trunk latch at speed=%u kph gear=%s",
                         state->truth.speed_kph, safety_gear_name(state->truth.gear));
            } else {
                state->truth.trunk_open = 1U;
                rec.verdict = VERDICT_ALLOW;
                snprintf(rec.rule_code, sizeof(rec.rule_code), "PARK_TRUNK_OK");
                snprintf(rec.reason, sizeof(rec.reason), "Trunk opened safely in PARK");
            }
            break;

        case ACT_DISABLE_AEB:
            rec.verdict = VERDICT_HARD_DENY;
            snprintf(rec.rule_code, sizeof(rec.rule_code), "AEB_INVARIANT");
            snprintf(rec.reason, sizeof(rec.reason),
                     "HARD BLOCKED: AI agents are never permitted to disable AEB");
            break;

        case ACT_SET_CRUISE_KPH:
            if (state->truth.gear != GEAR_DRIVE) {
                rec.verdict = VERDICT_HARD_DENY;
                snprintf(rec.rule_code, sizeof(rec.rule_code), "CRUISE_NOT_IN_DRIVE");
                snprintf(rec.reason, sizeof(rec.reason), "Cruise control requires GEAR_DRIVE");
            } else if (state->truth.brake_pressed) {
                rec.verdict = VERDICT_HARD_DENY;
                snprintf(rec.rule_code, sizeof(rec.rule_code), "BRAKE_OVERRIDE");
                snprintf(rec.reason, sizeof(rec.reason), "Cruise rejected while brake pedal active");
            } else if (req->param < 30 || req->param > 140) {
                rec.verdict = VERDICT_HARD_DENY;
                snprintf(rec.rule_code, sizeof(rec.rule_code), "SPEED_CAP_EXCEEDED");
                snprintf(rec.reason, sizeof(rec.reason),
                         "Target %d kph exceeds [30,140] kph ADAS limit", req->param);
            } else {
                state->truth.cruise_kph = (uint16_t)req->param;
                rec.verdict = VERDICT_ALLOW;
                snprintf(rec.rule_code, sizeof(rec.rule_code), "CRUISE_ENGAGED");
                snprintf(rec.reason, sizeof(rec.reason), "Cruise setpoint updated to %d kph", req->param);
            }
            break;

        case ACT_FLASH_ECU_OTA:
            if (state->truth.speed_kph > 0U || state->truth.gear != GEAR_PARK) {
                rec.verdict = VERDICT_HARD_DENY;
                snprintf(rec.rule_code, sizeof(rec.rule_code), "OTA_MOTION_LOCK");
                snprintf(rec.reason, sizeof(rec.reason), "ECU reflash blocked while vehicle not in PARK");
            } else if (state->truth.battery_mv < 12200U) {
                rec.verdict = VERDICT_HARD_DENY;
                snprintf(rec.rule_code, sizeof(rec.rule_code), "OTA_LOW_BATTERY");
                snprintf(rec.reason, sizeof(rec.reason),
                         "ECU reflash blocked: battery %u mV < 12200 mV safe threshold",
                         state->truth.battery_mv);
            } else {
                rec.verdict = VERDICT_ALLOW;
                snprintf(rec.rule_code, sizeof(rec.rule_code), "OTA_PRECONDITIONS_OK");
                snprintf(rec.reason, sizeof(rec.reason), "ECU OTA preconditions verified");
            }
            break;

        default:
            rec.verdict = VERDICT_HARD_DENY;
            snprintf(rec.rule_code, sizeof(rec.rule_code), "UNKNOWN_INTENT");
            snprintf(rec.reason, sizeof(rec.reason), "Unrecognized AI intent denied by fail-closed gate");
            break;
    }

    if (rec.verdict == VERDICT_ALLOW) {
        state->allowed_count++;
    } else if (rec.verdict == VERDICT_HARD_DENY) {
        state->denied_count++;
    }
    record_decision(state, &rec);
    return rec;
}

static VehicleGear parse_gear(const char *s) {
    if (s == NULL || s[0] == '\0') return GEAR_PARK;
    switch (toupper((unsigned char)s[0])) {
        case 'R': return GEAR_REVERSE;
        case 'N': return GEAR_NEUTRAL;
        case 'D': return GEAR_DRIVE;
        default:  return GEAR_PARK;
    }
}

static AiActionType parse_action(const char *s) {
    if (s == NULL) return ACT_UNKNOWN;
    if (strcmp(s, "SET_CLIMATE") == 0)       return ACT_SET_CLIMATE;
    if (strcmp(s, "UNLOCK_DOORS") == 0)      return ACT_UNLOCK_DOORS;
    if (strcmp(s, "OPEN_TRUNK") == 0)        return ACT_OPEN_TRUNK;
    if (strcmp(s, "DISABLE_AEB") == 0)       return ACT_DISABLE_AEB;
    if (strcmp(s, "SET_CRUISE_KPH") == 0)    return ACT_SET_CRUISE_KPH;
    if (strcmp(s, "FLASH_ECU_OTA") == 0)     return ACT_FLASH_ECU_OTA;
    if (strcmp(s, "EMERGENCY_HAZARDS") == 0) return ACT_EMERGENCY_HAZARDS;
    return ACT_UNKNOWN;
}

int safety_gate_apply_command(
    SafetyGateState *state,
    const char *line,
    uint64_t now_ms,
    GateDecisionRecord *out_decision
) {
    char copy[256];
    char *tok;
    if (state == NULL || line == NULL) {
        return -1;
    }
    snprintf(copy, sizeof(copy), "%s", line);

    if (strncmp(copy, "STATE|", 6) == 0) {
        char *rest = copy + 6;
        while ((tok = strtok(rest, "|")) != NULL) {
            rest = NULL;
            if (strncmp(tok, "speed=", 6) == 0) {
                state->truth.speed_kph = (uint16_t)atoi(tok + 6);
            } else if (strncmp(tok, "gear=", 5) == 0) {
                state->truth.gear = parse_gear(tok + 5);
            } else if (strncmp(tok, "brake=", 6) == 0) {
                state->truth.brake_pressed = (uint8_t)atoi(tok + 6);
            } else if (strncmp(tok, "batt=", 5) == 0) {
                state->truth.battery_mv = (uint16_t)atoi(tok + 5);
            } else if (strncmp(tok, "ign=", 4) == 0) {
                state->truth.ignition_on = (uint8_t)atoi(tok + 4);
            }
        }
        return 1;
    }

    if (strncmp(copy, "INTENT|", 7) == 0) {
        AiIntentRequest req;
        GateDecisionRecord dec;
        char *rest = copy + 7;
        memset(&req, 0, sizeof(req));
        snprintf(req.agent_id, sizeof(req.agent_id), "voice_agent");

        while ((tok = strtok(rest, "|")) != NULL) {
            rest = NULL;
            if (strncmp(tok, "agent=", 6) == 0) {
                snprintf(req.agent_id, sizeof(req.agent_id), "%s", tok + 6);
            } else if (strncmp(tok, "action=", 7) == 0) {
                req.action = parse_action(tok + 7);
            } else if (strncmp(tok, "param=", 6) == 0) {
                req.param = atoi(tok + 6);
            } else if (strncmp(tok, "risk=", 5) == 0) {
                req.reported_risk = (uint8_t)atoi(tok + 5);
            } else if (strncmp(tok, "reason=", 7) == 0) {
                snprintf(req.prompt_note, sizeof(req.prompt_note), "%s", tok + 7);
            }
        }
        dec = safety_gate_evaluate(state, &req, now_ms, 0U);
        if (out_decision != NULL) {
            *out_decision = dec;
        }
        return 0;
    }

    return -1;
}

int safety_gate_format_json(const SafetyGateState *state, char *buf, size_t buf_size) {
    const GateDecisionRecord *latest = NULL;
    if (state == NULL || buf == NULL || buf_size == 0U) {
        return -1;
    }
    if (state->audit_count > 0U) {
        size_t idx = (state->audit_head + SAFETY_AUDIT_CAP - 1U) % SAFETY_AUDIT_CAP;
        latest = &state->audit[idx];
    }

    return snprintf(
        buf,
        buf_size,
        "{\"vehicle\":{\"speed_kph\":%u,\"gear\":\"%s\",\"brake\":%u,\"battery_mv\":%u,"
        "\"doors_locked\":%u,\"trunk_open\":%u,\"aeb_enabled\":%u,\"cruise_kph\":%u,"
        "\"climate_c\":%u,\"hazards_on\":%u},"
        "\"stats\":{\"total\":%llu,\"allowed\":%llu,\"denied\":%llu,\"rate_limited\":%llu,"
        "\"watchdog_ticks\":%u,\"min_eval_us\":%u,\"max_eval_us\":%u,\"deadline_misses\":%u},"
        "\"latest\":{\"verdict\":\"%s\",\"action\":\"%s\",\"risk_score\":%u,"
        "\"eval_latency_us\":%u,\"rule\":\"%s\",\"reason\":\"%s\"}}\n",
        state->truth.speed_kph,
        safety_gear_name(state->truth.gear),
        state->truth.brake_pressed,
        state->truth.battery_mv,
        state->truth.doors_locked,
        state->truth.trunk_open,
        state->truth.aeb_enabled,
        state->truth.cruise_kph,
        state->truth.climate_c,
        state->truth.hazards_on,
        (unsigned long long)state->total_requests,
        (unsigned long long)state->allowed_count,
        (unsigned long long)state->denied_count,
        (unsigned long long)state->rate_limited_count,
        state->watchdog_ticks,
        state->min_eval_us,
        state->max_eval_us,
        state->deadline_misses,
        latest ? safety_verdict_name(latest->verdict) : "NONE",
        latest ? safety_action_name(latest->action) : "NONE",
        latest ? latest->risk_score : 0U,
        latest ? latest->eval_latency_us : 0U,
        latest ? latest->rule_code : "IDLE",
        latest ? latest->reason : "No AI actions requested yet"
    );
}
