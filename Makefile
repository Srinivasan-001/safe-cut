# SAFE-CUT M1 build (QNX SDP 8.0, x86_64 target).
# Run from a shell where qnxsdp-env has been sourced:
#   Windows : call %USERPROFILE%\qnx800\qnxsdp-env.bat && make
#   Linux   : source ~/qnx800/qnxsdp-env.sh && make

QCC     ?= qcc
VARIANT ?= gcc_ntox86_64
CFLAGS  := -V$(VARIANT) -std=gnu11 -O2 -g -Wall -Wextra -Werror -Iinclude
OUT     := build

LIBSRC  := lib/sc_proto.c lib/sc_common.c lib/sc_secpol.c lib/sc_revtab.c lib/sc_guard.c \
           lib/sc_topo.c lib/sc_topo_gen.c lib/sc_plan.c lib/sc_audit.c
HDRS    := $(wildcard include/*.h)

PROCS   := sc_sensor_sim sc_aeb sc_brake_rm sc_steer_rm sc_modem_rm \
           sc_ecall sc_tcu_app sc_infotainment sc_ids sc_resp_mgr
TOOLS   := sc_collect sc_revoke sc_bench sc_tel sc_audit_verify sc_uidprobe sc_launchd sc_ctl sc_attack
EVAL    := sc_eval
TESTS   := test_revtab test_topo test_plan test_audit test_guard test_reach

BINS    := $(addprefix $(OUT)/,$(PROCS) $(TOOLS) $(EVAL) $(TESTS))

.PHONY: all clean host-test
all: $(BINS)

$(OUT):
	mkdir -p $(OUT)

$(OUT)/sc_%: src/sc_%.c $(LIBSRC) $(HDRS) | $(OUT)
	$(QCC) $(CFLAGS) -o $@ $< $(LIBSRC)

$(OUT)/sc_%: tools/sc_%.c $(LIBSRC) $(HDRS) | $(OUT)
	$(QCC) $(CFLAGS) -o $@ $< $(LIBSRC)

$(OUT)/test_revtab: tests/test_revtab.c lib/sc_revtab.c include/sc_revtab.h tests/sc_test.h | $(OUT)
	$(QCC) $(CFLAGS) -o $@ tests/test_revtab.c lib/sc_revtab.c

# Generated allowlist / planner tables (single source: config/topology.json).
lib/sc_topo_gen.c: config/topology.json lib/sc_proto.c host/gen_topology.py
	python host/gen_topology.py config/topology.json lib/sc_proto.c $@

$(OUT)/test_topo: tests/test_topo.c lib/sc_topo.c lib/sc_topo_gen.c $(HDRS) tests/sc_test.h | $(OUT)
	$(QCC) $(CFLAGS) -o $@ tests/test_topo.c lib/sc_topo.c lib/sc_topo_gen.c

# Evaluation: same planner source, larger workspace for synthetic topologies.
$(OUT)/sc_eval: tools/sc_eval.c lib/sc_reach.c lib/sc_plan.c lib/sc_proto.c lib/sc_topo.c lib/sc_topo_gen.c $(HDRS) | $(OUT)
	$(QCC) $(CFLAGS) -DSC_PLAN_MAX_V=1024 -DSC_PLAN_MAX_CUT=512 -o $@ tools/sc_eval.c lib/sc_reach.c lib/sc_plan.c lib/sc_proto.c lib/sc_topo.c lib/sc_topo_gen.c

$(OUT)/test_reach: tests/test_reach.c lib/sc_reach.c lib/sc_plan.c lib/sc_topo.c lib/sc_topo_gen.c $(HDRS) tests/sc_test.h | $(OUT)
	$(QCC) $(CFLAGS) -o $@ tests/test_reach.c lib/sc_reach.c lib/sc_plan.c lib/sc_topo.c lib/sc_topo_gen.c

$(OUT)/test_plan: tests/test_plan.c lib/sc_plan.c lib/sc_topo.c lib/sc_topo_gen.c $(HDRS) tests/sc_test.h | $(OUT)
	$(QCC) $(CFLAGS) -o $@ tests/test_plan.c lib/sc_plan.c lib/sc_topo.c lib/sc_topo_gen.c

$(OUT)/test_audit: tests/test_audit.c lib/sc_audit.c include/sc_audit.h tests/sc_test.h | $(OUT)
	$(QCC) $(CFLAGS) -o $@ tests/test_audit.c lib/sc_audit.c

$(OUT)/test_guard: tests/test_guard.c $(LIBSRC) $(HDRS) tests/sc_test.h | $(OUT)
	$(QCC) $(CFLAGS) -o $@ tests/test_guard.c $(LIBSRC)

host-test:
	python -m unittest discover -s host -p "test_*.py"

clean:
	rm -rf $(OUT)
