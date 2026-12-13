#ifndef SAFETY_POLICY_H
#define SAFETY_POLICY_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SAFETY_AUDIT_CAP       32U
#define SAFETY_WINDOW_MS       1000U
#define SAFETY_MAX_REQ_PER_WIN 10U
#define SAFETY_BUDGET_US       1000U

typedef enum {
    GEAR_PARK = 0,
    GEAR_REVERSE = 1,
    GEAR_NEUTRAL = 2,
    GEAR_DRIVE = 3
} VehicleGear;

typedef enum {
    ACT_UNKNOWN = 0,
    ACT_SET_CLIMATE = 1,
    ACT_UNLOCK_DOORS = 2,
    ACT_OPEN_TRUNK = 3,
    ACT_DISABLE_AEB = 4,
    ACT_SET_CRUISE_KPH = 5,
    ACT_FLASH_ECU_OTA = 6,
    ACT_EMERGENCY_HAZARDS = 7
} AiActionType;

typedef enum {
    VERDICT_ALLOW = 0,
    VERDICT_HARD_DENY = 1,
    VERDICT_RATE_LIMITED = 2
} GateVerdict;

typedef struct {
    uint16_t    speed_kph;
    VehicleGear gear;
    uint8_t     brake_pressed;
    uint8_t     ignition_on;
    uint16_t    battery_mv;
    uint8_t     doors_locked;
    uint8_t     trunk_open;
    uint8_t     aeb_enabled;
    uint16_t    cruise_kph;
    uint16_t    climate_c;
    uint8_t     hazards_on;
} VehicleTruth;

typedef struct {
    AiActionType action;
    int32_t      param;
    uint8_t      reported_risk;
    char         agent_id[24];
    char         prompt_note[64];
} AiIntentRequest;

typedef struct {
    GateVerdict  verdict;
    AiActionType action;
    uint8_t      risk_score;
    uint32_t     eval_latency_us;
    uint64_t     timestamp_ms;
    char         rule_code[32];
    char         reason[96];
} GateDecisionRecord;

typedef struct {
    VehicleTruth       truth;
    GateDecisionRecord audit[SAFETY_AUDIT_CAP];
    size_t             audit_head;
    size_t             audit_count;
    uint64_t           total_requests;
    uint64_t           allowed_count;
    uint64_t           denied_count;
    uint64_t           rate_limited_count;
    uint64_t           window_start_ms;
    uint32_t           window_requests;
    uint32_t           watchdog_ticks;
    uint32_t           min_eval_us;
    uint32_t           max_eval_us;
    uint32_t           deadline_misses;
} SafetyGateState;

void safety_gate_init(SafetyGateState *state, uint64_t now_ms);
void safety_gate_pulse_tick(SafetyGateState *state, uint64_t now_ms);
GateDecisionRecord safety_gate_evaluate(
    SafetyGateState *state,
    const AiIntentRequest *req,
    uint64_t now_ms,
    uint32_t measured_eval_us
);
int safety_gate_apply_command(
    SafetyGateState *state,
    const char *line,
    uint64_t now_ms,
    GateDecisionRecord *out_decision
);
int safety_gate_format_json(const SafetyGateState *state, char *buf, size_t buf_size);

const char *safety_gear_name(VehicleGear gear);
const char *safety_action_name(AiActionType action);
const char *safety_verdict_name(GateVerdict verdict);

#ifdef __cplusplus
}
#endif

#endif /* SAFETY_POLICY_H */
