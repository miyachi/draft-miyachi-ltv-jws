##########################################################################
# LTV-JWS command-line tool build file for Linux/Unix
#
# Location: implementation/bin/Makefile
#
# The LTV-JWS library JAR is built by implementation/src/Makefile.
##########################################################################

SHELL := /bin/sh

JAVA  ?= java
JAVAC ?= javac

JAVAC_FLAGS := -encoding UTF-8

BIN_DIR      := $(CURDIR)
IMPL_DIR     := $(abspath $(BIN_DIR)/..)
LIB_DIR      := $(IMPL_DIR)/lib
EXAMPLES_DIR := $(abspath $(IMPL_DIR)/../examples)

MAIN_CLASS := LtvJwsTool
TOOL_SRC   := $(BIN_DIR)/LtvJwsTool.java
TOOL_CLASS := $(BIN_DIR)/$(MAIN_CLASS).class
APP_JAR    := $(LIB_DIR)/ossal-ltvjws-1.0.jar

JACKSON_CORE        := $(LIB_DIR)/jackson-core-2.21.0.jar
JACKSON_ANNOTATIONS := $(LIB_DIR)/jackson-annotations-2.21.jar
JACKSON_DATABIND    := $(LIB_DIR)/jackson-databind-2.21.0.jar

JACKSON_CP := $(JACKSON_CORE):$(JACKSON_ANNOTATIONS):$(JACKSON_DATABIND)
TOOL_CP    := $(APP_JAR):$(JACKSON_CP)

# Optional arguments passed to each verifier invocation.
# Example: make test TEST_OPTS=-offline
TEST_OPTS ?=

export JAVA

.PHONY: all tool launcher test test-offline clean check-libs java-version

all: tool launcher

tool: $(TOOL_CLASS)

java-version:
	@echo "Runtime compiler versions:"
	@$(JAVA) -version
	@$(JAVAC) -version

check-libs:
	@test -f "$(APP_JAR)" || { echo "Missing: $(APP_JAR)"; exit 1; }
	@test -f "$(JACKSON_CORE)" || { echo "Missing: $(JACKSON_CORE)"; exit 1; }
	@test -f "$(JACKSON_ANNOTATIONS)" || { echo "Missing: $(JACKSON_ANNOTATIONS)"; exit 1; }
	@test -f "$(JACKSON_DATABIND)" || { echo "Missing: $(JACKSON_DATABIND)"; exit 1; }

# Build the command-line class in implementation/bin.
# The library JAR is created separately by implementation/src/Makefile.
$(TOOL_CLASS): $(TOOL_SRC) $(APP_JAR) | check-libs
	$(JAVAC) $(JAVAC_FLAGS) -cp "$(TOOL_CP)" -d "$(BIN_DIR)" "$(TOOL_SRC)"

launcher: $(BIN_DIR)/LtvJwsTool.sh
	chmod +x "$(BIN_DIR)/LtvJwsTool.sh"

test: all
	@echo "### LTV/JWS SIG-B verify"
	@./LtvJwsTool.sh verify "$(EXAMPLES_DIR)/sig-b.json" $(TEST_OPTS)
	@echo "### LTV/JWS SIG-T verify"
	@./LtvJwsTool.sh verify "$(EXAMPLES_DIR)/sig-t.json" $(TEST_OPTS)
	@echo "### LTV/JWS Chained SIG verify"
	@./LtvJwsTool.sh verify "$(EXAMPLES_DIR)/sig-chained.json" $(TEST_OPTS)

test-offline: TEST_OPTS := -offline
test-offline: test

clean:
	rm -f "$(TOOL_CLASS)"
