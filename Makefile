CC      = gcc
CFLAGS  = -Wall -Wextra -g -I./include
SRC     = src/main.c \
          src/proc_select.c \
          src/mem_map.c \
          src/mem_dump.c \
          src/search.c \
          src/filter.c \
          src/utils.c
OBJ     = $(SRC:.c=.o)
TARGET  = proc_inspector

all: $(TARGET)

$(TARGET): $(OBJ)
	$(CC) $(CFLAGS) -o $@ $^

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJ) $(TARGET)

rebuild: clean all

INSTALL_DIR = /usr/local/bin

install: $(TARGET)
	install -m 755 $(TARGET) $(INSTALL_DIR)/$(TARGET)

uninstall:
	rm -f $(INSTALL_DIR)/$(TARGET)
