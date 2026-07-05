CC = gcc
TARGET = pcap_parser
SRC = pcap_parser.c

all:
	$(CC) -o $(TARGET) $(SRC) -lpcap

clean:
	rm -f $(TARGET)