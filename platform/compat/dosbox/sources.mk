DOSBOX_OUT ?= $(error DOSBOX_OUT is required)
DOSBOX_SOURCE ?= $(error DOSBOX_SOURCE is required)
DOSBOX_HOST ?= $(error DOSBOX_HOST is required)
DOSBOX_PROFILE ?= dos0
DOSBOX_DEFINES ?= -DABSD_DOS0_FIXTURE
CXX ?= absd-c++
CPPFLAGS += -DHAVE_CONFIG_H $(DOSBOX_DEFINES) -I$(DOSBOX_SOURCE)/include -I$(DOSBOX_SOURCE) -I$(DOSBOX_SOURCE)/src/dos -I$(DOSBOX_HOST) -I$(DOSBOX_SOURCE)/sdl-include
CPPFLAGS += -ffile-prefix-map=$(DOSBOX_SOURCE)=/dosbox -ffile-prefix-map=$(DOSBOX_HOST)=/absd-dosbox-host
CXXFLAGS ?= -Oz -std=gnu++17 -Wno-register

include $(DOSBOX_SOURCE)/src/cpu/Makefile.am
include $(DOSBOX_SOURCE)/src/debug/Makefile.am
include $(DOSBOX_SOURCE)/src/dos/Makefile.am
include $(DOSBOX_SOURCE)/src/fpu/Makefile.am
include $(DOSBOX_SOURCE)/src/gui/Makefile.am
include $(DOSBOX_SOURCE)/src/hardware/Makefile.am
include $(DOSBOX_SOURCE)/src/ints/Makefile.am
include $(DOSBOX_SOURCE)/src/misc/Makefile.am
include $(DOSBOX_SOURCE)/src/shell/Makefile.am
include $(DOSBOX_SOURCE)/src/platform/Makefile.am
include $(DOSBOX_SOURCE)/src/hardware/mame/Makefile.am
include $(DOSBOX_SOURCE)/src/hardware/serialport/Makefile.am
include $(DOSBOX_SOURCE)/src/libs/gui_tk/Makefile.am

dosbox_obj = $(DOSBOX_OUT)/dosbox.o
cpu_obj = $(patsubst $(DOSBOX_SOURCE)/src/%.cpp,$(DOSBOX_OUT)/%.o,$(addprefix $(DOSBOX_SOURCE)/src/cpu/,$(filter %.cpp,$(libcpu_a_SOURCES))))
debug_obj = $(patsubst $(DOSBOX_SOURCE)/src/%.cpp,$(DOSBOX_OUT)/%.o,$(addprefix $(DOSBOX_SOURCE)/src/debug/,$(filter %.cpp,$(libdebug_a_SOURCES))))
dos_obj = $(filter-out $(DOSBOX_OUT)/dos/cdrom_ioctl_linux.o $(DOSBOX_OUT)/dos/cdrom_image.o,$(patsubst $(DOSBOX_SOURCE)/src/%.cpp,$(DOSBOX_OUT)/%.o,$(addprefix $(DOSBOX_SOURCE)/src/dos/,$(filter %.cpp,$(libdos_a_SOURCES)))))
fpu_obj = $(patsubst $(DOSBOX_SOURCE)/src/%.cpp,$(DOSBOX_OUT)/%.o,$(addprefix $(DOSBOX_SOURCE)/src/fpu/,$(filter %.cpp,$(libfpu_a_SOURCES))))
hardware_obj = $(patsubst $(DOSBOX_SOURCE)/src/%.cpp,$(DOSBOX_OUT)/%.o,$(addprefix $(DOSBOX_SOURCE)/src/hardware/,$(filter %.cpp,$(libhardware_a_SOURCES))))
gui_obj = $(patsubst $(DOSBOX_SOURCE)/src/%.cpp,$(DOSBOX_OUT)/%.o,$(addprefix $(DOSBOX_SOURCE)/src/gui/,$(filter %.cpp,$(libgui_a_SOURCES))))
ints_obj = $(patsubst $(DOSBOX_SOURCE)/src/%.cpp,$(DOSBOX_OUT)/%.o,$(addprefix $(DOSBOX_SOURCE)/src/ints/,$(filter %.cpp,$(libints_a_SOURCES))))
misc_obj = $(patsubst $(DOSBOX_SOURCE)/src/%.cpp,$(DOSBOX_OUT)/%.o,$(addprefix $(DOSBOX_SOURCE)/src/misc/,$(filter %.cpp,$(libmisc_a_SOURCES))))
shell_obj = $(patsubst $(DOSBOX_SOURCE)/src/%.cpp,$(DOSBOX_OUT)/%.o,$(addprefix $(DOSBOX_SOURCE)/src/shell/,$(filter %.cpp,$(libshell_a_SOURCES))))
mame_obj = $(patsubst $(DOSBOX_SOURCE)/src/%.cpp,$(DOSBOX_OUT)/%.o,$(addprefix $(DOSBOX_SOURCE)/src/hardware/mame/,$(filter %.cpp,$(libmame_a_SOURCES))))
serial_obj = $(filter-out $(DOSBOX_OUT)/hardware/serialport/libserial.o,$(patsubst $(DOSBOX_SOURCE)/src/%.cpp,$(DOSBOX_OUT)/%.o,$(addprefix $(DOSBOX_SOURCE)/src/hardware/serialport/,$(filter %.cpp,$(libserial_a_SOURCES)))))
gui_tk_obj = $(patsubst $(DOSBOX_SOURCE)/src/%.cpp,$(DOSBOX_OUT)/%.o,$(addprefix $(DOSBOX_SOURCE)/src/libs/gui_tk/,$(filter %.cpp,$(libgui_tk_a_SOURCES))))
host_obj = $(DOSBOX_OUT)/host/sdl_absd.o $(DOSBOX_OUT)/host/dos0_observe.o $(DOSBOX_OUT)/host/cdrom_absd.o $(DOSBOX_OUT)/host/config_file_absd.o $(DOSBOX_HOST_TEST_RUNTIME)
ifeq ($(DOSBOX_PROFILE),dos1)
host_obj += $(DOSBOX_HOST_FDOS_IMAGE) $(DOSBOX_OUT)/host/dos1_observe.o
endif

all: $(DOSBOX_OUT)/dosbox

$(DOSBOX_OUT)/dosbox: $(dosbox_obj) $(cpu_obj) $(debug_obj) $(dos_obj) $(fpu_obj) $(hardware_obj) $(gui_obj) $(ints_obj) $(misc_obj) $(shell_obj) $(mame_obj) $(serial_obj) $(gui_tk_obj) $(host_obj) $(DOSBOX_POSIX)
	$(CXX) $(CXXFLAGS) -o $@ $^

$(DOSBOX_OUT)/%.o: $(DOSBOX_SOURCE)/src/%.cpp $(DOSBOX_SOURCE)/config.h $(DOSBOX_SOURCE)/sdl-include/SDL_config.h
	@mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c $< -o $@

$(DOSBOX_OUT)/host/%.o: $(DOSBOX_HOST)/%.cpp $(DOSBOX_HOST)/SDL_config.h $(DOSBOX_HOST)/config.h $(DOSBOX_SOURCE)/dos0_com.h
	@mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c $< -o $@

$(DOSBOX_HOST_FDOS_IMAGE): $(DOSBOX_HOST)/fdos_image_api.cpp $(DOSBOX_SOURCE)/fdos_image.h
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c $< -o $@

$(DOSBOX_OUT)/shell/shell.o: $(DOSBOX_SOURCE)/dos0_com.h
$(DOSBOX_OUT)/host/sdl_absd.o $(DOSBOX_OUT)/host/dos0_observe.o: $(DOSBOX_HOST)/sdl_absd.h $(DOSBOX_HOST)/dos0_observe.h $(DOSBOX_SOURCE)/sdl-include/SDL.h
$(DOSBOX_OUT)/host/sdl_absd.o: $(DOSBOX_HOST)/dosbox_session.h
$(DOSBOX_OUT)/host/dos1_observe.o: $(DOSBOX_HOST)/dos1_observe.h
$(DOSBOX_OUT)/host/config_file_absd.o: $(DOSBOX_HOST)/config_file_absd.h

print-sources:
	@printf '%s\n' $(patsubst $(DOSBOX_OUT)/%.o,$(DOSBOX_SOURCE)/src/%.cpp,$(cpu_obj) $(debug_obj) $(dos_obj) $(fpu_obj) $(hardware_obj) $(gui_obj) $(ints_obj) $(misc_obj) $(shell_obj) $(mame_obj) $(serial_obj) $(gui_tk_obj)) $(host_obj)
