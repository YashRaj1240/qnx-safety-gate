TARGET ?= x86_64
CC     := qcc -Vgcc_nto$(TARGET)
CFLAGS := -Wall -Wextra -O2

BUILD_DIR := build/$(TARGET)

all: $(BUILD_DIR)/safety_gate_resmgr $(BUILD_DIR)/safety_supervisor $(BUILD_DIR)/ai_agent_bridge

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/safety_gate_resmgr: src/safety_gate_resmgr.c src/safety_policy.c src/safety_policy.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) src/safety_gate_resmgr.c src/safety_policy.c -o $@ -lslog2

$(BUILD_DIR)/safety_supervisor: src/safety_supervisor.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) src/safety_supervisor.c -o $@

$(BUILD_DIR)/ai_agent_bridge: src/ai_agent_bridge.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) src/ai_agent_bridge.c -o $@

clean:
	rm -rf build
