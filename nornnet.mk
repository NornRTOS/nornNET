# nornNET as a module of a nornOS application. The application's app.mk says
#
#   NORNNET_DIR = $(abspath $(dir $(lastword $(MAKEFILE_LIST)))../..)   # or a fixed path
#   MODULES    += $(NORNNET_DIR)/nornnet.mk
#
# and the nornOS Makefile includes this file, which appends to MOD_SRC, MOD_INC and
# MOD_CFLAGS. An nn_config.h next to the application overrides the NN_CFG_* defaults.
NN_DIR := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))

MOD_SRC    += $(wildcard $(NN_DIR)/nn/*.c) $(NN_DIR)/os/nn_os_nornos.c $(NN_DIR)/drv/nn_drv_loop.c $(NN_DIR)/drv/nn_drv_slip.c
MOD_INC    += -I$(NN_DIR)/nn -I$(NN_DIR)/os -I$(NN_DIR)/drv
MOD_CFLAGS += -DNN_OS_NORNOS
ifneq ($(wildcard $(APPDIR)/nn_config.h),)
  MOD_CFLAGS += -DNN_CONFIG_H
endif

# Board specific drivers.
ifeq ($(BOARD),esp32)
  MOD_SRC += $(NN_DIR)/drv/nn_drv_openeth.c
endif

# The `net` command for nosh, only when nornSHELL is among the application's modules.
# An application without the shell compiles none of it; the stack is the same either way.
ifneq ($(filter %/nosh.mk,$(MODULES)),)
  MOD_SRC += $(NN_DIR)/cmd/nn_cmd_net.c
  MOD_INC += -I$(NN_DIR)/cmd
endif
