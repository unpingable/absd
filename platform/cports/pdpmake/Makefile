# Invoke with make -f cports/pdpmake/Makefile from the platform root.
PORT := cports/pdpmake
SPAWN := cports/spawn
SOURCES := $(wildcard $(PORT)/upstream/*.c) $(PORT)/pd_metadata.c $(PORT)/pd_process.c $(SPAWN)/absd_spawn.c
OUT ?= build/pdpmake
HOST_CC ?= cc
ABSD_CC ?= absd-cc
POSIX_ARCHIVE ?= build/cports/lib/libabsd-posix.a
.PHONY: host target check check-process check-policy
host: $(OUT)/pdpmake-host
target: $(OUT)/pdpmake
$(OUT):
	mkdir -p $@
$(OUT)/pdpmake-host: $(SOURCES) $(PORT)/upstream/make.h $(PORT)/pd_metadata.h $(PORT)/pd_process.h $(SPAWN)/absd_spawn.h | $(OUT)
	$(HOST_CC) -std=c99 -O2 -DPD_PROCESS_RESTRICTED_HOST -DABSD_SPAWN_HOST_STUB $(SOURCES) -o $@
$(OUT)/pdpmake: $(SOURCES) $(PORT)/upstream/make.h $(PORT)/pd_metadata.h $(PORT)/pd_process.h $(SPAWN)/absd_spawn.h $(POSIX_ARCHIVE) | $(OUT)
	$(ABSD_CC) -O2 $(SOURCES) $(POSIX_ARCHIVE) -o $@
check: $(OUT)/pdpmake-host check-process check-policy
	$(HOST_CC) -std=c99 -Wall -Wextra -Werror $(PORT)/tests/metadata.c $(PORT)/pd_metadata.c -o $(OUT)/metadata-test
	$(OUT)/metadata-test
	python3 $(PORT)/tests/fixtures.py $(OUT)/pdpmake-host $(OUT)/fixtures
$(OUT)/process-test: $(PORT)/tests/process.c $(PORT)/pd_process.c $(PORT)/pd_process.h $(SPAWN)/absd_spawn.c $(SPAWN)/absd_spawn.h c/include/absd/runtime.h c/libabs/errno_map.c | $(OUT)
	$(HOST_CC) -std=c99 -Wall -Wextra -Werror -Ic/include $(PORT)/tests/process.c $(PORT)/pd_process.c $(SPAWN)/absd_spawn.c c/libabs/errno_map.c -o $@
check-process: $(OUT)/process-test
	python3 $(PORT)/tests/process-controls.py $(OUT)/process-test
$(OUT)/policy-test: $(filter-out $(PORT)/pd_process.c $(SPAWN)/absd_spawn.c,$(SOURCES)) $(PORT)/tests/policy_mock.c $(PORT)/pd_process.h | $(OUT)
	$(HOST_CC) -std=c99 -O2 $(filter-out $(PORT)/pd_process.c $(SPAWN)/absd_spawn.c,$(SOURCES)) $(PORT)/tests/policy_mock.c -o $@
check-policy: $(OUT)/policy-test
	python3 $(PORT)/tests/policy.py $(OUT)/policy-test $(OUT)/policy-fixtures
