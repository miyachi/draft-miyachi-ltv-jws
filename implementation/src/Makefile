##########################################################################
#
# Module Name : LtvJws
# Description : Build the LtvJws library JAR
#
# Run from: implementation/src
#

SHELL := /bin/sh

JAVAC ?= javac
JAR   ?= jar

JAVAC_FLAGS ?= -encoding UTF-8

SRC_DIR   := org/ossal/LtvJws
LIB_DIR   := ../lib
BUILD_DIR := .build
TARGET    := $(LIB_DIR)/ossal-ltvjws-1.0.jar

JACKSON_CORE        := $(LIB_DIR)/jackson-core-2.21.0.jar
JACKSON_ANNOTATIONS := $(LIB_DIR)/jackson-annotations-2.21.jar
JACKSON_DATABIND    := $(LIB_DIR)/jackson-databind-2.21.0.jar

JACKSON_CP := $(JACKSON_CORE):$(JACKSON_ANNOTATIONS):$(JACKSON_DATABIND)

SRCS := \
	$(SRC_DIR)/ASN1_OBJ.java \
	$(SRC_DIR)/ILtvJws.java \
	$(SRC_DIR)/ITimeStamp.java \
	$(SRC_DIR)/LtvJws.java \
	$(SRC_DIR)/PKI.java \
	$(SRC_DIR)/TimeStamp.java

.PHONY: all clean check-libs

all: $(TARGET)

check-libs:
	@test -f "$(JACKSON_CORE)" || { echo "Missing: $(JACKSON_CORE)"; exit 1; }
	@test -f "$(JACKSON_ANNOTATIONS)" || { echo "Missing: $(JACKSON_ANNOTATIONS)"; exit 1; }
	@test -f "$(JACKSON_DATABIND)" || { echo "Missing: $(JACKSON_DATABIND)"; exit 1; }

$(TARGET): $(SRCS) check-libs | $(LIB_DIR)
	rm -rf "$(BUILD_DIR)"
	mkdir -p "$(BUILD_DIR)"
	$(JAVAC) $(JAVAC_FLAGS) -cp "$(JACKSON_CP)" -d "$(BUILD_DIR)" $(SRCS)
	$(JAR) cf "$(TARGET)" -C "$(BUILD_DIR)" org

$(LIB_DIR):
	mkdir -p "$(LIB_DIR)"

clean:
	rm -rf "$(BUILD_DIR)"
	rm -f "$(TARGET)"
