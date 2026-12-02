package wormhole

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
)

// The length field of a record arrives before the record can be
// authenticated. A length that cannot be right must be an error, not a
// panic or a multi-gigabyte allocation.
func TestReadRecordRejectsInvalidLength(t *testing.T) {
	for _, length := range []uint32{0, 1, 24, 39, maxRecordSize + 1, 0xffffffff} {
		client, server := net.Pipe()
		go func() {
			prefix := make([]byte, 4+24) // length, then nonce 0
			binary.BigEndian.PutUint32(prefix, length)
			server.Write(prefix)
			server.Close()
		}()

		cryptor := newTransportCryptor(client, make([]byte, 32), "transit_record_sender_key", "transit_record_receiver_key")
		_, err := cryptor.readRecord()
		if err == nil || !strings.Contains(err.Error(), "invalid length") {
			t.Errorf("readRecord with length %d: err = %v, want an invalid length error", length, err)
		}
		client.Close()
	}
}

// The limits on a record's length are exact: the shortest record (an empty
// plaintext) and the longest allowed must still be read.
func TestReadRecordAcceptsLengthsAtTheLimits(t *testing.T) {
	// An empty record written by the other side round-trips.
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	key := make([]byte, 32)
	writer := newTransportCryptor(server, key, "transit_record_receiver_key", "transit_record_sender_key")
	reader := newTransportCryptor(client, key, "transit_record_sender_key", "transit_record_receiver_key")
	go writer.writeRecord(nil)
	if rec, err := reader.readRecord(); err != nil || len(rec) != 0 {
		t.Fatalf("empty record: got %d bytes, err %v", len(rec), err)
	}

	// The largest length is accepted as a length: with the stream cut
	// short after the prefix, the error is about the missing data.
	client2, server2 := net.Pipe()
	defer client2.Close()
	go func() {
		prefix := make([]byte, 4+24)
		binary.BigEndian.PutUint32(prefix, maxRecordSize)
		server2.Write(prefix)
		server2.Close()
	}()
	reader2 := newTransportCryptor(client2, key, "transit_record_sender_key", "transit_record_receiver_key")
	if _, err := reader2.readRecord(); err == nil || strings.Contains(err.Error(), "invalid length") {
		t.Fatalf("record of the maximum length: err = %v, want a read error", err)
	}
}
