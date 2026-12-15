package wire

import (
	"bytes"
	"fmt"
	"testing"
)

func TestTransportDecoderFragmentedSplitsAndLimit(t *testing.T) {
	payload := append([]byte("alpha"), End...)
	payload = append(payload, Escape...)
	payload = append(payload, "omega"...)
	record := EncodeRecord(payload)
	for split := 0; split <= len(record); split++ {
		d, err := NewDecoder(1024)
		if err != nil {
			t.Fatal(err)
		}
		a, err := d.Feed(record[:split])
		if err != nil {
			t.Fatalf("split %d part 1: %v", split, err)
		}
		b, err := d.Feed(record[split:])
		if err != nil {
			t.Fatalf("split %d part 2: %v", split, err)
		}
		events := append(a, b...)
		if len(events) != 1 || events[0].Kind != "record" || !bytes.Equal(events[0].Payload, payload) {
			t.Fatalf("split %d decoded wrong event: %+v", split, events)
		}
		if err := d.Finish(); err != nil {
			t.Fatalf("split %d finish: %v", split, err)
		}
	}

	d, err := NewDecoder(8)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Feed(EncodeRecord(bytes.Repeat([]byte{'a'}, 16))); err == nil {
		t.Fatal("oversized record accepted")
	}
	if _, err := d.Feed(EncodeRecord([]byte("ok"))); err == nil {
		t.Fatal("failed decoder accepted further input")
	}
}

func TestHTTPParse204AndReplyRejectsRequest(t *testing.T) {
	noCL204 := []byte("HTTP/1.1 204 No Content\r\n\r\n")
	h, err := ParseHTTP(noCL204, true)
	if err != nil || h.Status != 204 || len(h.Body) != 0 {
		t.Fatalf("204 without Content-Length rejected: h=%+v err=%v", h, err)
	}
	if _, err := ParseHTTP([]byte("HTTP/1.1 200 OK\r\n\r\n"), true); err == nil {
		t.Fatal("200 without Content-Length accepted")
	}

	reqPDU := []byte("POST /e1cib/login HTTP/1.1\r\nContent-Length: 0\r\n\r\n")
	file, err := HTTPFile(reqPDU)
	if err != nil {
		t.Fatal(err)
	}
	rpc, err := Pack([]any{1, uint32(1007), 1, file, 3, 0, 2, SecurityBlob(nil), 2, []any{"B", 1}, 0})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseHTTPReply(append(rpc, 0x83)); err == nil {
		t.Fatal("ParseHTTPReply accepted embedded HTTP request PDU")
	}

	for _, total := range []int{16383, 16384, 16385, 32768} {
		prefix := "HTTP/1.1 200 OK\r\nContent-Length: 00000\r\n\r\n"
		bodyLen := total - len(prefix)
		respPDU := append([]byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %05d\r\n\r\n", bodyLen)), bytes.Repeat([]byte{'x'}, bodyLen)...)
		respFile, err := HTTPFile(respPDU)
		if err != nil {
			t.Fatal(err)
		}
		respRPC, err := Pack([]any{1, uint32(1007), 1, respFile, 3, 0, 2, SecurityBlob(nil), 2, []any{"B", 1}, 0})
		if err != nil {
			t.Fatal(err)
		}
		reply, err := ParseHTTPReply(append(respRPC, 0x83))
		if err != nil || !bytes.Equal(reply.PDU, respPDU) {
			t.Fatalf("boundary %d round trip failed: err=%v", total, err)
		}
	}
}
