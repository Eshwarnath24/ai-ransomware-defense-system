CC      := gcc
CFLAGS  := -O2 -Wall -Wextra -Werror
TARGET  := fanotify_sensor
SRC     := fanotify_sensor.c

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $(TARGET) $(SRC)

clean:
	rm -f $(TARGET)
