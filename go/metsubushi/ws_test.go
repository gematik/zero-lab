// Copyright (Change Date see Readme), gematik GmbH
//
// Licensed under the EUPL, Version 1.2 or - as soon they will be approved by the
// European Commission – subsequent versions of the EUPL (the "Licence").
// You may not use this work except in compliance with the Licence.
//
// You find a copy of the Licence in the "Licence" file or at
// https://joinup.ec.europa.eu/collection/eupl/eupl-text-eupl-12
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the Licence is distributed on an "AS IS" basis,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either expressed or implied.
// In case of changes by gematik find details in the "Readme" file.
//
// See the Licence for the specific language governing permissions and limitations under the Licence.
//
// *******
//
// For additional notes and disclaimer from gematik and in case of changes by gematik,
// find details in the "Readme" file.

package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// wsClient is the client side of RFC 6455 as far as the tests need it, written here so that the server is
// tested against the RFC's wire format and not against itself.
type wsClient struct {
	t    *testing.T
	conn net.Conn
	br   *bufio.Reader
}

func wsServer(t *testing.T, l limits) string {
	t.Helper()
	srv := httptest.NewServer(newHandler(l))
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

// wsHandshake sends the opening handshake with the headers given, one "Name: value" each, and returns the
// answer.
func wsHandshake(t *testing.T, addr string, headers ...string) (*wsClient, *http.Response) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	request := "GET /api/ws HTTP/1.1\r\nHost: " + addr + "\r\n" + strings.Join(headers, "\r\n") + "\r\n\r\n"
	if len(headers) == 0 {
		request = "GET /api/ws HTTP/1.1\r\nHost: " + addr + "\r\n\r\n"
	}
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &wsClient{t: t, conn: conn, br: br}, resp
}

func wsDial(t *testing.T, addr string) *wsClient {
	t.Helper()
	c, resp := wsHandshake(t, addr,
		"Upgrade: websocket",
		"Connection: Upgrade",
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
		"Sec-WebSocket-Version: 13",
	)
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("handshake answered %d", resp.StatusCode)
	}
	return c
}

// send writes one frame; first is FIN, RSV and opcode as on the wire.
func (c *wsClient) send(first byte, masked bool, payload []byte) {
	c.t.Helper()
	frame := []byte{first}
	maskBit := byte(0)
	if masked {
		maskBit = 0x80
	}
	switch n := len(payload); {
	case n < 126:
		frame = append(frame, maskBit|byte(n))
	case n <= 0xffff:
		frame = append(frame, maskBit|126)
		frame = binary.BigEndian.AppendUint16(frame, uint16(n))
	default:
		frame = append(frame, maskBit|127)
		frame = binary.BigEndian.AppendUint64(frame, uint64(n))
	}
	if masked {
		key := [4]byte{0x37, 0xfa, 0x21, 0x3d}
		frame = append(frame, key[:]...)
		for i, b := range payload {
			frame = append(frame, b^key[i%4])
		}
	} else {
		frame = append(frame, payload...)
	}
	if _, err := c.conn.Write(frame); err != nil {
		c.t.Fatal(err)
	}
}

// recv reads one frame from the server, which must not mask (RFC 6455 §5.1).
func (c *wsClient) recv() (first byte, payload []byte) {
	c.t.Helper()
	var head [2]byte
	if _, err := io.ReadFull(c.br, head[:]); err != nil {
		c.t.Fatalf("reading a frame: %v", err)
	}
	if head[1]&0x80 != 0 {
		c.t.Fatal("the server masked a frame")
	}
	n := uint64(head[1] & 0x7f)
	switch n {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			c.t.Fatal(err)
		}
		n = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			c.t.Fatal(err)
		}
		n = binary.BigEndian.Uint64(ext[:])
	}
	payload = make([]byte, n)
	if _, err := io.ReadFull(c.br, payload); err != nil {
		c.t.Fatal(err)
	}
	return head[0], payload
}

// expectClose reads the server's close frame with the status code given, and then the end of the connection.
func (c *wsClient) expectClose(code uint16) {
	c.t.Helper()
	first, payload := c.recv()
	if first != 0x88 {
		c.t.Fatalf("frame %#x %q, want a close", first, payload)
	}
	if len(payload) < 2 || binary.BigEndian.Uint16(payload) != code {
		c.t.Fatalf("close payload %x, want status %d", payload, code)
	}
	if _, err := c.br.ReadByte(); !errors.Is(err, io.EOF) {
		c.t.Fatalf("after the close frame: %v, want the end of the connection", err)
	}
}

func closePayload(code uint16, reason string) []byte {
	return append(binary.BigEndian.AppendUint16(nil, code), reason...)
}

// The first byte of a frame: FIN with an opcode, or an opcode alone for a fragment that others follow. A
// continuation has the opcode 0, so the last fragment of a message is FIN alone.
const (
	wsContinuation = 0x0
	wsText         = 0x1
	wsBinary       = 0x2
	wsFin          = 0x80
	wsLastFragment = wsFin
)

// TestWebSocketHandshakeAnswersTheAcceptOfRFC6455 uses the key and the Sec-WebSocket-Accept of RFC 6455 §1.3,
// and shows that the server then waits: it sends nothing a client did not ask for.
func TestWebSocketHandshakeAnswersTheAcceptOfRFC6455(t *testing.T) {
	c, resp := wsHandshake(t, wsServer(t, testLimits),
		"Upgrade: WebSocket",
		"Connection: keep-alive, Upgrade",
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
		"Sec-WebSocket-Version: 13",
		"Sec-WebSocket-Protocol: chat, superchat",
		"Sec-WebSocket-Extensions: permessage-deflate",
	)
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d, want 101", resp.StatusCode)
	}
	if got := resp.Header.Get("Sec-WebSocket-Accept"); got != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Fatalf("Sec-WebSocket-Accept %q", got)
	}
	if !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") || !strings.EqualFold(resp.Header.Get("Connection"), "upgrade") {
		t.Fatalf("Upgrade %q, Connection %q", resp.Header.Get("Upgrade"), resp.Header.Get("Connection"))
	}
	// RFC 6455 §4.2.2: a subprotocol the client offered may be chosen, an extension only if the server
	// implements it. An echo speaks every subprotocol, and no extension.
	if got := resp.Header.Get("Sec-WebSocket-Protocol"); got != "chat" {
		t.Fatalf("Sec-WebSocket-Protocol %q, want the first offered", got)
	}
	if got := resp.Header.Get("Sec-WebSocket-Extensions"); got != "" {
		t.Fatalf("Sec-WebSocket-Extensions %q, want none", got)
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	var netErr net.Error
	if b, err := c.br.ReadByte(); !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("the server sent %#x unprompted (%v)", b, err)
	}
}

// TestWebSocketHandshakeRefusesWhatIsNotAnOpeningHandshake shows the answers of RFC 6455 §4.2.1 and §4.4: 426
// with the version spoken where the request is no upgrade or names another version, 400 for a key that is not
// 16 bytes in base64, and no subprotocol echoed that is not a token.
func TestWebSocketHandshakeRefusesWhatIsNotAnOpeningHandshake(t *testing.T) {
	addr := wsServer(t, testLimits)
	cases := []struct {
		name    string
		headers []string
		status  int
	}{
		{"plain GET", nil, http.StatusUpgradeRequired},
		{"no Connection: Upgrade", []string{"Upgrade: websocket", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Version: 13"}, http.StatusUpgradeRequired},
		{"another protocol", []string{"Upgrade: h2c", "Connection: Upgrade", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Version: 13"}, http.StatusUpgradeRequired},
		{"version 8", []string{"Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Version: 8"}, http.StatusUpgradeRequired},
		{"no key", []string{"Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Version: 13"}, http.StatusBadRequest},
		{"short key", []string{"Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Key: c2hvcnQ=", "Sec-WebSocket-Version: 13"}, http.StatusBadRequest},
		{"key not base64", []string{"Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Key: !!!!!!!!!!!!!!!!!!!!!!==", "Sec-WebSocket-Version: 13"}, http.StatusBadRequest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, resp := wsHandshake(t, addr, c.headers...)
			if resp.StatusCode != c.status {
				t.Fatalf("status %d, want %d", resp.StatusCode, c.status)
			}
			if c.status == http.StatusUpgradeRequired {
				if resp.Header.Get("Sec-WebSocket-Version") != "13" || !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
					t.Fatalf("426 without the protocol and version to upgrade to: %v", resp.Header)
				}
			}
		})
	}

	_, resp := wsHandshake(t, addr,
		"Upgrade: websocket",
		"Connection: Upgrade",
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
		"Sec-WebSocket-Version: 13",
		"Sec-WebSocket-Protocol: not a token",
	)
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Sec-WebSocket-Protocol") != "" {
		t.Fatalf("status %d, Sec-WebSocket-Protocol %q, want 101 and none", resp.StatusCode, resp.Header.Get("Sec-WebSocket-Protocol"))
	}
}

// TestWebSocketEchoesTextAndBinaryMessages shows a JSON text message coming back byte for byte, as `zeta ws`
// expects, and binary messages of each of the three length encodings of RFC 6455 §5.2.
func TestWebSocketEchoesTextAndBinaryMessages(t *testing.T) {
	c := wsDial(t, wsServer(t, limits{maxBytes: 1 << 20, wsMaxMessage: 1 << 20, wsIdle: 5 * time.Second}))

	message := []byte(`{"jsonrpc": "2.0",  "method":"ping", "params": {"ü": [1, 2.50, null]}, "id": 1}`)
	c.send(wsFin|wsText, true, message)
	first, payload := c.recv()
	if first != wsFin|wsText || !bytes.Equal(payload, message) {
		t.Fatalf("frame %#x %q, want the text message unchanged", first, payload)
	}

	for _, n := range []int{0, 125, 126, 65535, 65536, 1 << 20} {
		message := make([]byte, n)
		for i := range message {
			message[i] = byte(i * 7)
		}
		c.send(wsFin|wsBinary, true, message)
		first, payload := c.recv()
		if first != wsFin|wsBinary || !bytes.Equal(payload, message) {
			t.Fatalf("binary message of %d bytes: frame %#x of %d bytes", n, first, len(payload))
		}
	}
}

// TestWebSocketAssemblesFragmentsAndAnswersAPingBetweenThem shows RFC 6455 §5.4: a message in three frames comes
// back as one, and a ping between the fragments is answered at once, with its payload, before the message is
// complete.
func TestWebSocketAssemblesFragmentsAndAnswersAPingBetweenThem(t *testing.T) {
	c := wsDial(t, wsServer(t, testLimits))

	c.send(wsText, true, []byte(`{"part":`))
	c.send(wsContinuation, true, []byte(` "one",`))
	c.send(wsFin|0x9, true, []byte("are you there"))
	first, payload := c.recv()
	if first != wsFin|0xA || string(payload) != "are you there" {
		t.Fatalf("frame %#x %q, want the pong of the ping", first, payload)
	}
	// An unsolicited pong is a heartbeat that expects no answer (§5.5.3).
	c.send(wsFin|0xA, true, []byte("heartbeat"))
	c.send(wsLastFragment, true, []byte(` "more": "ü"}`))
	first, payload = c.recv()
	if want := `{"part": "one", "more": "ü"}`; first != wsFin|wsText || string(payload) != want {
		t.Fatalf("frame %#x %q, want the text message %q in one frame", first, payload, want)
	}

	// A code point split between two frames is valid in the message (§5.6).
	u := []byte("ü")
	c.send(wsText, true, u[:1])
	c.send(wsLastFragment, true, u[1:])
	if first, payload = c.recv(); first != wsFin|wsText || string(payload) != "ü" {
		t.Fatalf("frame %#x %q, want ü", first, payload)
	}
}

// TestWebSocketClosesWhenTheClientCloses shows the closing handshake of RFC 6455 §5.5.1 and §7: the server
// answers a close frame with the client's status code, or none if it gave none, and ends the connection.
func TestWebSocketClosesWhenTheClientCloses(t *testing.T) {
	addr := wsServer(t, testLimits)

	c := wsDial(t, addr)
	c.send(wsFin|wsText, true, []byte("before"))
	c.recv()
	c.send(wsFin|0x8, true, closePayload(1000, "done"))
	c.expectClose(1000)

	c = wsDial(t, addr)
	c.send(wsFin|0x8, true, closePayload(4321, ""))
	c.expectClose(4321)

	c = wsDial(t, addr)
	c.send(wsFin|0x8, true, nil)
	first, payload := c.recv()
	if first != 0x88 || len(payload) != 0 {
		t.Fatalf("frame %#x %x, want a close without a status", first, payload)
	}
	if _, err := c.br.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("after the close frame: %v", err)
	}
}

// TestWebSocketClosesAMessageAboveTheBoundWith1009 shows the bound on a message, in one frame and summed over
// fragments, and that the server answers from the frame's header: it does not wait for a payload it will not
// take.
func TestWebSocketClosesAMessageAboveTheBoundWith1009(t *testing.T) {
	addr := wsServer(t, testLimits)

	c := wsDial(t, addr)
	c.send(wsFin|wsBinary, true, make([]byte, testLimits.wsMaxMessage))
	if first, payload := c.recv(); first != wsFin|wsBinary || int64(len(payload)) != testLimits.wsMaxMessage {
		t.Fatalf("a message of exactly the bound: frame %#x of %d bytes", first, len(payload))
	}
	c.send(wsFin|wsBinary, true, make([]byte, testLimits.wsMaxMessage+1))
	c.expectClose(1009)

	c = wsDial(t, addr)
	c.send(wsBinary, true, make([]byte, 600))
	c.send(wsContinuation, true, make([]byte, 425))
	c.expectClose(1009)

	// The header alone, announcing 1 GiB that never comes.
	c = wsDial(t, addr)
	if _, err := c.conn.Write([]byte{wsFin | wsBinary, 0x80 | 127, 0, 0, 0, 0, 0x40, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	c.expectClose(1009)
}

// TestWebSocketClosesOnAProtocolError shows the failures of RFC 6455 answered with their status: 1002 for a frame
// that is unmasked (§5.1), has a reserved bit (§5.2) or opcode, a control frame that is fragmented or longer than
// 125 bytes (§5.5), a continuation of nothing and a new message inside another (§5.4), a close payload of one
// byte or with a status that may not be sent (§7.4); 1007 for text that is not UTF-8 (§8.1).
func TestWebSocketClosesOnAProtocolError(t *testing.T) {
	addr := wsServer(t, testLimits)
	type frame struct {
		first   byte
		masked  bool
		payload []byte
	}
	cases := []struct {
		name   string
		frames []frame
		code   uint16
	}{
		{"unmasked", []frame{{wsFin | wsText, false, []byte("plain")}}, 1002},
		{"reserved bit", []frame{{wsFin | 0x40 | wsText, true, []byte("compressed?")}}, 1002},
		{"reserved opcode", []frame{{wsFin | 0x3, true, nil}}, 1002},
		{"reserved control opcode", []frame{{wsFin | 0xB, true, nil}}, 1002},
		{"fragmented ping", []frame{{0x9, true, []byte("pi")}}, 1002},
		{"long ping", []frame{{wsFin | 0x9, true, make([]byte, 126)}}, 1002},
		{"continuation of nothing", []frame{{wsLastFragment, true, []byte("tail")}}, 1002},
		{"message inside a message", []frame{{wsText, true, []byte("a")}, {wsFin | wsText, true, []byte("b")}}, 1002},
		{"close payload of one byte", []frame{{wsFin | 0x8, true, []byte{0x03}}}, 1002},
		{"close status 1005", []frame{{wsFin | 0x8, true, closePayload(1005, "")}}, 1002},
		{"close status 999", []frame{{wsFin | 0x8, true, closePayload(999, "")}}, 1002},
		{"close reason not UTF-8", []frame{{wsFin | 0x8, true, closePayload(1000, "\xff")}}, 1007},
		{"text not UTF-8", []frame{{wsFin | wsText, true, []byte{'a', 0xff}}}, 1007},
		{"fragmented text not UTF-8", []frame{{wsText, true, []byte{0xc3}}, {wsLastFragment, true, []byte("a")}}, 1007},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := wsDial(t, addr)
			for _, f := range tc.frames {
				c.send(f.first, f.masked, f.payload)
			}
			c.expectClose(tc.code)
		})
	}
}

// TestWebSocketClosesAnIdleConnectionWith1001 shows the bound on the time between frames: a client that says
// nothing is told that the server goes away, and a ping keeps the connection.
func TestWebSocketClosesAnIdleConnectionWith1001(t *testing.T) {
	c := wsDial(t, wsServer(t, limits{maxBytes: 1024, wsMaxMessage: 1024, wsIdle: 400 * time.Millisecond}))
	start := time.Now()
	for range 3 {
		time.Sleep(200 * time.Millisecond)
		c.send(wsFin|0x9, true, nil)
		if first, _ := c.recv(); first != wsFin|0xA {
			t.Fatalf("frame %#x, want a pong", first)
		}
	}
	c.expectClose(1001)
	if elapsed := time.Since(start); elapsed < 900*time.Millisecond {
		t.Fatalf("closed after %v, though pinged until 600 ms and idle for 400 ms", elapsed)
	}
}

// FuzzReadFrame feeds the frame parser what a client may send: it returns a frame within the limit given, or an
// error, and never reads past a refused header.
func FuzzReadFrame(f *testing.F) {
	f.Add([]byte{0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58}, int64(1024))
	f.Add([]byte{0x01, 0x83, 0, 0, 0, 0, 'a', 'b', 'c'}, int64(1024))
	f.Add([]byte{0x89, 0x80, 1, 2, 3, 4}, int64(0))
	f.Add([]byte{0x88, 0x82, 0, 0, 0, 0, 0x03, 0xe8}, int64(1024))
	f.Add([]byte{0x82, 0xfe, 0x01, 0x00, 1, 2, 3, 4}, int64(1024))
	f.Add([]byte{0x82, 0xff, 0, 0, 0, 0, 0x40, 0, 0, 0, 1, 2, 3, 4}, int64(1024))
	f.Add([]byte{0x82, 0xff, 0x80, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4}, int64(1024))
	f.Add([]byte{0xc1, 0x80, 0, 0, 0, 0}, int64(1024))
	f.Add([]byte{0x81, 0x05, 'h', 'e', 'l', 'l', 'o'}, int64(1024))
	f.Fuzz(func(t *testing.T, data []byte, limit int64) {
		if limit < 0 || limit > 1<<16 {
			t.Skip()
		}
		r := bytes.NewReader(data)
		fr, err := readFrame(r, limit)
		if err != nil {
			return
		}
		if fr.opcode >= 0x8 {
			if len(fr.payload) > 125 || !fr.fin {
				t.Fatalf("control frame of %d bytes, fin %v", len(fr.payload), fr.fin)
			}
		} else if int64(len(fr.payload)) > limit {
			t.Fatalf("data frame of %d bytes above the limit %d", len(fr.payload), limit)
		}
		header := 2 + 4
		switch {
		case len(fr.payload) > 0xffff:
			header += 8
		case len(fr.payload) > 125:
			header += 2
		}
		if consumed := len(data) - r.Len(); consumed != header+len(fr.payload) {
			t.Fatalf("consumed %d bytes for a frame of %d", consumed, header+len(fr.payload))
		}
	})
}
