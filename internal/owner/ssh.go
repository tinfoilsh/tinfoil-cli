package owner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	perimeter "github.com/tinfoilsh/confidential-agent-monitor/client/owner"
	"golang.org/x/crypto/ssh"
)

const (
	ConnectTimeout        = 30 * time.Second
	commandTimeout        = 10 * time.Minute
	maxCommandOutputBytes = 1 << 12
)

// Authenticate only against the SSH host key endorsed by attestation.
func Connect(conn net.Conn, host string, hostKey ssh.PublicKey, signer ssh.Signer, user string) (*ssh.Client, error) {
	return perimeter.Connect(conn, host, hostKey, signer, user)
}

func OpenChannel(client *ssh.Client, dir, host, token string) (ssh.Channel, error) {
	return perimeter.OpenChannel(client, profileGenerations(dir), host, token)
}

func SendCommand(ctx context.Context, dial func(context.Context) (*ssh.Client, error), command string, body []byte) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	client, err := dial(ctx)
	if err != nil {
		return "", err
	}
	defer client.Close()
	stop := context.AfterFunc(ctx, func() { client.Close() })
	defer stop()
	session, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer session.Close()
	session.Stdin = bytes.NewReader(body)
	var output, message limitedCommandOutput
	session.Stdout, session.Stderr = &output, &message
	if err := session.Run(command); err != nil {
		var exit *ssh.ExitError
		if !errors.As(err, &exit) {
			return "", fmt.Errorf("owner command has an unknown outcome: %w", err)
		}
		return "", fmt.Errorf("%w: %s", err, strings.TrimSpace(string(message)+string(output)))
	}
	return strings.TrimSpace(string(output)), nil
}

type limitedCommandOutput []byte

func (b *limitedCommandOutput) Write(p []byte) (int, error) {
	n := min(len(p), maxCommandOutputBytes-len(*b))
	*b = append(*b, p[:n]...)
	return len(p), nil
}
