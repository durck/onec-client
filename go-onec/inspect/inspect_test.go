package inspect

import (
	"bytes"
	"onec/wire"
	"testing"
)

func TestAnalyzeDistinguishesEmbeddedHTTPRequestAndResponse(t *testing.T) {
	target := wire.MustUUID("12345678-1234-5678-9abc-123456789abc")
	reqPDU := []byte("POST /e1cib/login HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
	reqRPC, err := wire.HTTPRequest(target, 1007, reqPDU, nil, false, false)
	if err != nil {
		t.Fatal(err)
	}
	report, err := Analyze(bytes.NewReader(wire.EncodeRecord(reqRPC)), Options{})
	if err != nil || !report.Complete || len(report.Events) != 1 {
		t.Fatalf("request analysis failed: complete=%v events=%d err=%v", report.Complete, len(report.Events), err)
	}
	if report.Events[0].RPC == nil || report.Events[0].RPC.Shape != "http_request" {
		t.Fatalf("expected http_request shape, got %+v", report.Events[0].RPC)
	}

	// An HTTP-request-shaped RPC carrying an embedded HTTP *response* must not
	// be classified as http_request.
	respPDU := []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	respFile, err := wire.HTTPFile(respPDU)
	if err != nil {
		t.Fatal(err)
	}
	fakeReq, err := wire.Pack([]any{
		0, target, uint32(1008), 4, wire.HTTPInterface, 0, 1, 3, 0,
		respFile, 2, wire.SecurityBlob(nil), 2, []any{"B", 0},
	})
	if err != nil {
		t.Fatal(err)
	}
	report2, err := Analyze(bytes.NewReader(wire.EncodeRecord(fakeReq)), Options{})
	if err != nil || len(report2.Events) != 1 {
		t.Fatalf("response-in-request analysis failed: err=%v events=%d", err, len(report2.Events))
	}
	rpc := report2.Events[0].RPC
	if rpc == nil || rpc.Shape != "invalid_http_request" || len(rpc.Files) != 1 ||
		rpc.Files[0].HTTP == nil || rpc.Files[0].HTTP.Direction != "response" {
		t.Fatalf("expected a rejected request containing a decoded response, got %+v", rpc)
	}

	var txt bytes.Buffer
	if err := WriteText(&txt, report); err != nil || txt.Len() == 0 {
		t.Fatalf("WriteText failed: len=%d err=%v", txt.Len(), err)
	}
}
