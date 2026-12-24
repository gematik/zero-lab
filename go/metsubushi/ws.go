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
	"crypto/sha1" //nolint:gosec // G505: RFC 6455 §4.2.2 defines Sec-WebSocket-Accept by SHA-1; it authenticates nothing
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

// The server side of RFC 6455, as far as an echo needs it and without a dependency: the opening handshake, frames
// with their masking, fragmented messages with control frames between the fragments, and the closing handshake.
// No extension is negotiated, so a reserved bit is an error and nothing is compressed.

const (
	opContinuation = 0x0
	opText         = 0x1
	opBinary       = 0x2
	opClose        = 0x8
	opPing         = 0x9
	opPong         = 0xA

	closeNormal        = 1000
	closeGoingAway     = 1001
	closeProtocolError = 1002
	closeInvalidData   = 1007
	closeTooBig        = 1009

	maxControlPayload = 125

	// wsAcceptGUID is the constant of RFC 6455 §1.3.
	wsAcceptGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

	// wsWriteTimeout bounds a write to a client that does not read, and how long the server reads on after its
	// own close frame.
	wsWriteTimeout = 10 * time.Second
	wsLinger       = time.Second
)

type frame struct {
	fin     bool
	opcode  byte
	payload []byte
}

// wsError is a failure that is answered with a close frame of its status code.
type wsError struct {
	code   uint16
	reason string
}

func (e *wsError) Error() string { return e.reason }

func protocolError(reason string) error {
	return &wsError{code: closeProtocolError, reason: reason}
}

// readFrame reads one frame of a client, unmasked. limit bounds the payload of a data frame; a control frame is
// bounded by the RFC. A frame is refused from its header, before its masking key and payload are read.
func readFrame(r io.Reader, limit int64) (frame, error) {
	var head [2]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return frame{}, err
	}
	f := frame{fin: head[0]&0x80 != 0, opcode: head[0] & 0x0f}
	if head[0]&0x70 != 0 {
		return frame{}, protocolError("reserved bit set without an extension")
	}
	switch f.opcode {
	case opContinuation, opText, opBinary, opClose, opPing, opPong:
	default:
		return frame{}, protocolError("reserved opcode")
	}
	// §5.1: a server closes the connection on a frame that is not masked.
	if head[1]&0x80 == 0 {
		return frame{}, protocolError("frame not masked")
	}
	n := uint64(head[1] & 0x7f)
	if f.opcode >= opClose {
		// §5.5: control frames are not fragmented and carry at most 125 bytes.
		if !f.fin || n > maxControlPayload {
			return frame{}, protocolError("control frame fragmented or longer than 125 bytes")
		}
	} else {
		// §5.2: the length is in the fewest bytes that hold it.
		switch n {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(r, ext[:]); err != nil {
				return frame{}, err
			}
			n = uint64(binary.BigEndian.Uint16(ext[:]))
			if n < 126 {
				return frame{}, protocolError("length not in its shortest form")
			}
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(r, ext[:]); err != nil {
				return frame{}, err
			}
			n = binary.BigEndian.Uint64(ext[:])
			if n>>63 != 0 || n <= 0xffff {
				return frame{}, protocolError("length not in its shortest form")
			}
		}
		if limit < 0 || n > uint64(limit) {
			return frame{}, &wsError{code: closeTooBig, reason: "message too big"}
		}
	}
	var mask [4]byte
	if _, err := io.ReadFull(r, mask[:]); err != nil {
		return frame{}, err
	}
	// Read as it arrives, not into a buffer of the announced length: memory follows what a client sent.
	payload, err := io.ReadAll(io.LimitReader(r, int64(n)))
	if err != nil {
		return frame{}, err
	}
	if uint64(len(payload)) != n {
		return frame{}, io.ErrUnexpectedEOF
	}
	for i := range payload {
		payload[i] ^= mask[i%4]
	}
	f.payload = payload
	return f, nil
}

// appendFrameHeader writes the header of an unfragmented, unmasked frame, as a server sends it.
func appendFrameHeader(dst []byte, opcode byte, n int) []byte {
	dst = append(dst, 0x80|opcode)
	switch {
	case n <= maxControlPayload:
		return append(dst, byte(n))
	case n <= 0xffff:
		return binary.BigEndian.AppendUint16(append(dst, 126), uint16(n))
	default:
		return binary.BigEndian.AppendUint64(append(dst, 127), uint64(n))
	}
}

// closeStatusSendable reports whether an endpoint may send the status in a close frame (§7.4.1, §7.4.2): not
// the codes reserved for local use (1005, 1006, 1015) or undefined.
func closeStatusSendable(code uint16) bool {
	switch {
	case code >= 1000 && code <= 1014:
		return code < 1004 || code > 1006
	case code >= 3000 && code <= 4999:
		return true
	}
	return false
}

func headerHasToken(h http.Header, name, token string) bool {
	for _, line := range h.Values(name) {
		for item := range strings.SplitSeq(line, ",") {
			if strings.EqualFold(strings.TrimSpace(item), token) {
				return true
			}
		}
	}
	return false
}

// isToken reports whether s is a token of RFC 9110 §5.6.2, which a subprotocol has to be.
func isToken(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range []byte(s) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

func wsAccept(key string) string {
	sum := sha1.Sum([]byte(key + wsAcceptGUID)) //nolint:gosec // G401: the hash RFC 6455 §4.2.2 prescribes
	return base64.StdEncoding.EncodeToString(sum[:])
}

// handleWS upgrades the connection and echoes every message. The Origin is not checked: the echo holds nothing
// a page of another origin could reach through it.
func handleWS(l limits) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !headerHasToken(r.Header, "Connection", "upgrade") || !headerHasToken(r.Header, "Upgrade", "websocket") ||
			strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version")) != "13" {
			// §4.4: the version this server speaks goes with the refusal.
			w.Header().Set("Connection", "Upgrade")
			w.Header().Set("Upgrade", "websocket")
			w.Header().Set("Sec-WebSocket-Version", "13")
			writeJSON(w, http.StatusUpgradeRequired, map[string]any{"error": "this is a WebSocket endpoint: upgrade to websocket, version 13"})
			return
		}
		key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
		if nonce, err := base64.StdEncoding.DecodeString(key); err != nil || len(nonce) != 16 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Sec-WebSocket-Key must be 16 bytes in base64"})
			return
		}
		// An echo speaks whatever subprotocol the client does; some clients fail a handshake that chose none
		// of those they offered.
		subprotocol, _, _ := strings.Cut(r.Header.Get("Sec-WebSocket-Protocol"), ",")
		subprotocol = strings.TrimSpace(subprotocol)

		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		defer conn.Close()

		answer := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + wsAccept(key) + "\r\n"
		if isToken(subprotocol) {
			answer += "Sec-WebSocket-Protocol: " + subprotocol + "\r\n"
		}
		_ = conn.SetDeadline(time.Now().Add(wsWriteTimeout))
		if _, err := io.WriteString(conn, answer+"\r\n"); err != nil {
			return
		}
		(&wsConn{conn: conn, br: rw.Reader, limits: l}).echo()
	}
}

type wsConn struct {
	conn   net.Conn
	br     *bufio.Reader
	limits limits
}

func (c *wsConn) write(opcode byte, payload []byte) error {
	_ = c.conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
	buffers := net.Buffers{appendFrameHeader(make([]byte, 0, 10), opcode, len(payload)), payload}
	_, err := buffers.WriteTo(c.conn)
	return err
}

// fail sends the close frame of an error and ends the connection so that the frame arrives: closing with the
// client's rest unread would reset the connection and could take the close frame with it, so the server stops
// sending and reads on for a moment.
func (c *wsConn) fail(code uint16, reason string) {
	if err := c.write(opClose, append(binary.BigEndian.AppendUint16(nil, code), reason...)); err != nil {
		return
	}
	if tcp, ok := c.conn.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(wsLinger))
	_, _ = io.Copy(io.Discard, c.br)
}

func (c *wsConn) echo() {
	var (
		message    []byte
		opcode     byte
		assembling bool
	)
	for {
		_ = c.conn.SetReadDeadline(time.Now().Add(c.limits.wsIdle))
		f, err := readFrame(c.br, c.limits.wsMaxMessage-int64(len(message)))
		if err != nil {
			var failure *wsError
			var netErr net.Error
			switch {
			case errors.As(err, &failure):
				c.fail(failure.code, failure.reason)
			case errors.As(err, &netErr) && netErr.Timeout():
				c.fail(closeGoingAway, "idle")
			}
			return
		}
		switch f.opcode {
		case opPing:
			if err := c.write(opPong, f.payload); err != nil {
				return
			}
			continue
		case opPong:
			continue
		case opClose:
			c.close(f.payload)
			return
		case opContinuation:
			if !assembling {
				c.fail(closeProtocolError, "continuation without a message")
				return
			}
			message = append(message, f.payload...)
		default:
			if assembling {
				c.fail(closeProtocolError, "new message inside a fragmented one")
				return
			}
			assembling, opcode, message = true, f.opcode, f.payload
		}
		if !f.fin {
			continue
		}
		// §8.1: text is UTF-8 as a whole message; a code point may be split between fragments.
		if opcode == opText && !utf8.Valid(message) {
			c.fail(closeInvalidData, "text is not UTF-8")
			return
		}
		if err := c.write(opcode, message); err != nil {
			return
		}
		assembling, message = false, nil
	}
}

// close answers the client's close frame with its status (§5.5.1), or with none where it gave none.
func (c *wsConn) close(payload []byte) {
	switch {
	case len(payload) == 0:
		_ = c.write(opClose, nil)
	case len(payload) == 1 || !closeStatusSendable(binary.BigEndian.Uint16(payload)):
		c.fail(closeProtocolError, "invalid close status")
	case !utf8.Valid(payload[2:]):
		c.fail(closeInvalidData, "close reason is not UTF-8")
	default:
		_ = c.write(opClose, payload[:2])
	}
}
