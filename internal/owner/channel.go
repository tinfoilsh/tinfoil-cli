package owner

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"

	"github.com/coder/websocket"
	"github.com/flynn/noise"
	"github.com/tinfoilsh/tinfoil-cli/internal/controlplane"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/ssh"
)

const (
	ownerRelayProtocol   = "tinfoil-owner-v1"
	ownerSocketPath      = "/api/containers/%s/owner/ws"
	ownerSessionContext  = "tinfoil owner session v1\x00"
	maxOwnerMessageBytes = 512 << 10
	// A frame is a flag byte, then data filling the rest of one Noise message.
	ownerFrameBytes = noise.MaxMsgLen - 1 - chacha20poly1305.Overhead
	ownerFrameMore  = 0
	ownerFrameLast  = 1
)

var ownerCipherSuite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s)

// ownerSession is one NK handshake to an attested key, then a hello the caller's key signs over its hash.
type ownerSession struct {
	serverKey []byte
	prologue  string
	hello     map[string]any
}

// ownerChannel carries whole messages over a WebSocket, encrypted for the last session opened on it.
type ownerChannel struct {
	conn       *websocket.Conn
	send, recv *noise.CipherState
	calls      uint64
}

// openOwnerChannel runs session's handshake over the owner WebSocket Controlplane relays unchanged to container id.
func openOwnerChannel(ctx context.Context, cp *controlplane.Client, id string, signer ssh.Signer, session ownerSession) (*ownerChannel, error) {
	conn, err := cp.Socket(ctx, controlplane.Pathf(ownerSocketPath, id), ownerRelayProtocol)
	if err != nil {
		return nil, err
	}
	conn.SetReadLimit(noise.MaxMsgLen)
	c := &ownerChannel{conn: conn}
	if err := c.handshake(ctx, signer, session); err != nil {
		conn.CloseNow()
		return nil, fmt.Errorf("owner session: %w", err)
	}
	return c, nil
}

func (c *ownerChannel) handshake(ctx context.Context, signer ssh.Signer, session ownerSession) error {
	hs, err := noise.NewHandshakeState(noise.Config{CipherSuite: ownerCipherSuite, Pattern: noise.HandshakeNK, Initiator: true,
		Prologue: []byte(session.prologue), PeerStatic: session.serverKey})
	if err != nil {
		return err
	}
	message, _, _, err := hs.WriteMessage(nil, nil)
	if err == nil {
		err = c.conn.Write(ctx, websocket.MessageBinary, message)
	}
	if err == nil {
		_, message, err = c.conn.Read(ctx)
	}
	if err == nil {
		_, c.send, c.recv, err = hs.ReadMessage(nil, message)
	}
	if err != nil {
		return err
	}
	signature, err := sshSignature(signer, append([]byte(ownerSessionContext), hs.ChannelBinding()...))
	if err != nil {
		return err
	}
	hello := maps.Clone(session.hello)
	// Perimeters and bunkers released before ssh_signature check only this bare blob; drop it once none run.
	hello["key"], hello["ssh_signature"], hello["signature"] = authorizedKeyLine(signer.PublicKey()), ssh.Marshal(signature), signature.Blob
	data, err := json.Marshal(hello)
	if err != nil {
		return err
	}
	return c.write(ctx, data)
}

func (c *ownerChannel) write(ctx context.Context, message []byte) error {
	for {
		n := min(len(message), ownerFrameBytes)
		flag := byte(ownerFrameMore)
		if n == len(message) {
			flag = ownerFrameLast
		}
		frame, err := c.send.Encrypt(nil, nil, append([]byte{flag}, message[:n]...))
		if err == nil {
			err = c.conn.Write(ctx, websocket.MessageBinary, frame)
		}
		if err != nil || flag == ownerFrameLast {
			return err
		}
		message = message[n:]
	}
}

func (c *ownerChannel) read(ctx context.Context) ([]byte, error) {
	var message []byte
	for {
		_, frame, err := c.conn.Read(ctx)
		if err == nil {
			frame, err = c.recv.Decrypt(nil, nil, frame)
		}
		if err == nil && (len(frame) == 0 || frame[0] > ownerFrameLast || len(message)+len(frame)-1 > maxOwnerMessageBytes) {
			err = errors.New("malformed frame")
		}
		if err != nil {
			return nil, err
		}
		message = append(message, frame[1:]...)
		if frame[0] == ownerFrameLast {
			return message, nil
		}
	}
}

// call makes one owner call and waits for its reply: GET without input, POST with it.
func (c *ownerChannel) call(ctx context.Context, path string, input, out any) error {
	request := struct {
		ID     uint64 `json:"id"`
		Method string `json:"method"`
		Path   string `json:"path"`
		Body   []byte `json:"body"`
	}{ID: c.calls, Method: http.MethodGet, Path: path}
	c.calls++
	if input != nil {
		var err error
		if request.Body, err = json.Marshal(input); err != nil {
			return err
		}
		defer clear(request.Body)
		request.Method = http.MethodPost
	}
	data, err := json.Marshal(request)
	if err != nil {
		return err
	}
	defer clear(data)
	if err := c.write(ctx, data); err != nil {
		return err
	}
	var reply struct {
		ID     uint64 `json:"id"`
		Status int    `json:"status"`
		Body   []byte `json:"body"`
	}
	if data, err = c.read(ctx); err == nil {
		err = json.Unmarshal(data, &reply)
	}
	if err != nil || reply.ID != request.ID {
		return fmt.Errorf("owner call has an unknown outcome: %w", errors.Join(err, errors.New("no reply to this call")))
	}
	if reply.Status != http.StatusOK {
		return fmt.Errorf("owner call returned HTTP %d: %s", reply.Status, bytes.TrimSpace(reply.Body))
	}
	return json.Unmarshal(reply.Body, out)
}

// sshSignature signs data, using SHA-512 rather than SHA-1 for an RSA key.
func sshSignature(signer ssh.Signer, data []byte) (*ssh.Signature, error) {
	if rsa, ok := signer.(ssh.AlgorithmSigner); ok && signer.PublicKey().Type() == ssh.KeyAlgoRSA {
		return rsa.SignWithAlgorithm(rand.Reader, data, ssh.KeyAlgoRSASHA512)
	}
	return signer.Sign(rand.Reader, data)
}
