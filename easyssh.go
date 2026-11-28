// Package easyssh provides a simple implementation of some SSH protocol
// features in Go. You can simply run a command on a remote server or get a file
// even simpler than native console SSH client. You don't need to think about
// Dials, sessions, defers, or public keys... Let easyssh think about it!
package easyssh

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ScaleFT/sshkeys"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const (
	defaultTimeout    = 60 * time.Second
	defaultBufferSize = 4096
)

var (
	// ErrProxyDialTimeout is returned when proxy dial connection times out
	ErrProxyDialTimeout = errors.New("proxy dial timeout")
	// ErrFingerprintMismatch is returned when the remote host key fingerprint does not match the configured one.
	ErrFingerprintMismatch = errors.New("ssh: host key fingerprint mismatch")
	// ErrInvalidTargetFile is returned when an SCP target filename contains characters
	// that would corrupt the SCP control stream (newline, carriage return, or NUL).
	ErrInvalidTargetFile = errors.New("easyssh: invalid characters in target filename")
)

type Protocol string

const (
	PROTOCOL_TCP  Protocol = "tcp"  //nolint:staticcheck // Preserve the exported name for API compatibility.
	PROTOCOL_TCP4 Protocol = "tcp4" //nolint:staticcheck // Preserve the exported name for API compatibility.
	PROTOCOL_TCP6 Protocol = "tcp6" //nolint:staticcheck // Preserve the exported name for API compatibility.
)

type (
	// MakeConfig Contains main authority information.
	// User field should be a name of user on remote server (ex. john in ssh john@example.com).
	// Server field should be a remote machine address (ex. example.com in ssh john@example.com)
	// Key is a path to private key on your local machine.
	// Port is SSH server port on remote machine.
	// Note: easyssh looking for private key in user's home directory (ex. /home/john + Key).
	// Then ensure your Key begins from '/' (ex. /.ssh/id_rsa)
	MakeConfig struct {
		User         string
		Server       string
		Key          string
		KeyPath      string
		Port         string
		Protocol     Protocol
		Passphrase   string
		Password     string
		Timeout      time.Duration
		Proxy        DefaultConfig
		ReadBuffSize int
		Ciphers      []string
		KeyExchanges []string
		Fingerprint  string

		// Enable the use of insecure ciphers and key exchange methods.
		// This enables the use of the the following insecure ciphers and key exchange methods:
		// - aes128-cbc
		// - aes192-cbc
		// - aes256-cbc
		// - 3des-cbc
		// - diffie-hellman-group-exchange-sha256
		// - diffie-hellman-group-exchange-sha1
		// Those algorithms are insecure and may allow plaintext data to be recovered by an attacker.
		UseInsecureCipher bool

		// RequestPty requests a pseudo-terminal from the server.
		RequestPty bool
	}

	// DefaultConfig for ssh proxy config
	DefaultConfig struct {
		User         string
		Server       string
		Key          string
		KeyPath      string
		Port         string
		Protocol     Protocol
		Passphrase   string
		Password     string
		Timeout      time.Duration
		Ciphers      []string
		KeyExchanges []string
		Fingerprint  string

		// Enable the use of insecure ciphers and key exchange methods.
		// This enables the use of the the following insecure ciphers and key exchange methods:
		// - aes128-cbc
		// - aes192-cbc
		// - aes256-cbc
		// - 3des-cbc
		// - diffie-hellman-group-exchange-sha256
		// - diffie-hellman-group-exchange-sha1
		// Those algorithms are insecure and may allow plaintext data to be recovered by an attacker.
		UseInsecureCipher bool
	}
)

// returns ssh.Signer parsed from the private key file at keypath, as given
// (it is not resolved against the home directory). A non-empty passphrase is
// used to decrypt the key.
// (ex. pubkey,err := getKeyFile("/home/user/.ssh/id_rsa", "") )
func getKeyFile(keypath, passphrase string) (ssh.Signer, error) {
	var pubkey ssh.Signer
	var err error
	buf, err := os.ReadFile(keypath)
	if err != nil {
		return nil, err
	}

	if passphrase != "" {
		pubkey, err = sshkeys.ParseEncryptedPrivateKey(buf, []byte(passphrase))
	} else {
		pubkey, err = ssh.ParsePrivateKey(buf)
	}

	if err != nil {
		return nil, err
	}

	return pubkey, nil
}

// returns *ssh.ClientConfig and io.Closer.
// if io.Closer is not nil, io.Closer.Close() should be called when
// *ssh.ClientConfig is no longer used.
func getSSHConfig(config DefaultConfig) (*ssh.ClientConfig, io.Closer) {
	var sshAgent io.Closer

	// auths holds the detected ssh auth methods
	auths := []ssh.AuthMethod{}

	// figure out what auths are requested, what is supported
	if config.Password != "" {
		auths = append(auths, ssh.Password(config.Password))
	}
	if config.KeyPath != "" {
		if pubkey, err := getKeyFile(config.KeyPath, config.Passphrase); err != nil {
			log.Printf("getKeyFile error: %v\n", err)
		} else {
			auths = append(auths, ssh.PublicKeys(pubkey))
		}
	}

	if config.Key != "" {
		var signer ssh.Signer
		var err error
		if config.Passphrase != "" {
			signer, err = sshkeys.ParseEncryptedPrivateKey(
				[]byte(config.Key),
				[]byte(config.Passphrase),
			)
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(config.Key))
		}

		if err != nil {
			log.Printf("ssh.ParsePrivateKey: %v\n", err)
		} else {
			auths = append(auths, ssh.PublicKeys(signer))
		}
	}

	if sock, err := net.Dial("unix", os.Getenv("SSH_AUTH_SOCK")); err == nil {
		sshAgent = sock
		auths = append(auths, ssh.PublicKeysCallback(agent.NewClient(sock).Signers))
	}

	c := ssh.Config{}
	if config.UseInsecureCipher {
		c.SetDefaults()
		c.Ciphers = append(c.Ciphers, "aes128-cbc", "aes192-cbc", "aes256-cbc", "3des-cbc")
		c.KeyExchanges = append(
			c.KeyExchanges,
			"diffie-hellman-group-exchange-sha1",
			"diffie-hellman-group-exchange-sha256",
		)
	}

	if len(config.Ciphers) > 0 {
		c.Ciphers = append(c.Ciphers, config.Ciphers...)
	}

	if len(config.KeyExchanges) > 0 {
		c.KeyExchanges = append(c.KeyExchanges, config.KeyExchanges...)
	}

	hostKeyCallback := ssh.InsecureIgnoreHostKey()
	if config.Fingerprint != "" {
		hostKeyCallback = func(hostname string, remote net.Addr, publicKey ssh.PublicKey) error {
			if ssh.FingerprintSHA256(publicKey) != config.Fingerprint {
				return ErrFingerprintMismatch
			}
			return nil
		}
	}

	return &ssh.ClientConfig{
		Config:          c,
		Timeout:         config.Timeout,
		User:            config.User,
		Auth:            auths,
		HostKeyCallback: hostKeyCallback,
	}, sshAgent
}

// Connect to remote server using MakeConfig struct and returns *ssh.Session
func (ssh_conf *MakeConfig) Connect() (*ssh.Session, *ssh.Client, error) {
	var client *ssh.Client
	var err error

	// Default protocol is: tcp.
	if ssh_conf.Protocol == "" {
		ssh_conf.Protocol = PROTOCOL_TCP
	}
	if ssh_conf.Proxy.Protocol == "" {
		ssh_conf.Proxy.Protocol = PROTOCOL_TCP
	}

	targetConfig, closer := getSSHConfig(DefaultConfig{
		User:              ssh_conf.User,
		Key:               ssh_conf.Key,
		KeyPath:           ssh_conf.KeyPath,
		Passphrase:        ssh_conf.Passphrase,
		Password:          ssh_conf.Password,
		Timeout:           ssh_conf.Timeout,
		Ciphers:           ssh_conf.Ciphers,
		KeyExchanges:      ssh_conf.KeyExchanges,
		Fingerprint:       ssh_conf.Fingerprint,
		UseInsecureCipher: ssh_conf.UseInsecureCipher,
	})
	if closer != nil {
		defer func() { _ = closer.Close() }()
	}

	// Enable proxy command
	if ssh_conf.Proxy.Server != "" {
		proxyConfig, closer := getSSHConfig(DefaultConfig{
			User:              ssh_conf.Proxy.User,
			Key:               ssh_conf.Proxy.Key,
			KeyPath:           ssh_conf.Proxy.KeyPath,
			Passphrase:        ssh_conf.Proxy.Passphrase,
			Password:          ssh_conf.Proxy.Password,
			Timeout:           ssh_conf.Proxy.Timeout,
			Ciphers:           ssh_conf.Proxy.Ciphers,
			KeyExchanges:      ssh_conf.Proxy.KeyExchanges,
			Fingerprint:       ssh_conf.Proxy.Fingerprint,
			UseInsecureCipher: ssh_conf.Proxy.UseInsecureCipher,
		})
		if closer != nil {
			defer func() { _ = closer.Close() }()
		}

		proxyClient, err := ssh.Dial(
			string(ssh_conf.Proxy.Protocol),
			net.JoinHostPort(ssh_conf.Proxy.Server, ssh_conf.Proxy.Port),
			proxyConfig,
		)
		if err != nil {
			return nil, nil, err
		}

		// Apply timeout to the connection from proxy to target server
		timeout := ssh_conf.Timeout
		if timeout == 0 {
			timeout = defaultTimeout
		}

		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()

		type connResult struct {
			conn net.Conn
			err  error
		}

		connCh := make(chan connResult, 1)
		go func() {
			conn, err := proxyClient.Dial(
				string(ssh_conf.Protocol),
				net.JoinHostPort(ssh_conf.Server, ssh_conf.Port),
			)
			select {
			case connCh <- connResult{conn: conn, err: err}:
				// Successfully sent result
			case <-ctx.Done():
				// Context was cancelled, clean up the connection if it was established
				if conn != nil {
					_ = conn.Close()
				}
			}
		}()

		var conn net.Conn
		select {
		case result := <-connCh:
			conn = result.conn
			err = result.err
		case <-ctx.Done():
			_ = proxyClient.Close()
			return nil, nil, fmt.Errorf("%w: %v", ErrProxyDialTimeout, ctx.Err())
		}

		if err != nil {
			_ = proxyClient.Close()
			return nil, nil, err
		}

		ncc, chans, reqs, err := ssh.NewClientConn(
			conn,
			net.JoinHostPort(ssh_conf.Server, ssh_conf.Port),
			targetConfig,
		)
		if err != nil {
			_ = proxyClient.Close()
			return nil, nil, err
		}

		client = ssh.NewClient(ncc, chans, reqs)
		// Close the proxy client once the target client is closed by the caller.
		go func() {
			_ = client.Wait()
			_ = proxyClient.Close()
		}()
	} else {
		client, err = ssh.Dial(
			string(ssh_conf.Protocol),
			net.JoinHostPort(ssh_conf.Server, ssh_conf.Port),
			targetConfig,
		)
		if err != nil {
			return nil, nil, err
		}
	}

	session, err := client.NewSession()
	if err != nil {
		return nil, nil, err
	}

	// Request a pseudo-terminal if this option is set
	if ssh_conf.RequestPty {
		modes := ssh.TerminalModes{
			ssh.ECHO:          0,     // disable echoing
			ssh.TTY_OP_ISPEED: 14400, // input speed = 14.4kbaud
			ssh.TTY_OP_OSPEED: 14400, // output speed = 14.4kbaud
		}
		if err := session.RequestPty("xterm", 80, 40, modes); err != nil {
			_ = session.Close()
			return nil, nil, err
		}
	}

	return session, client, nil
}

// Stream returns one channel that combines the stdout and stderr of the command
// as it is run on the remote machine, and another that sends true when the
// command is done. The sessions and channels will then be closed.
func (ssh_conf *MakeConfig) Stream(
	command string,
	timeout ...time.Duration,
) (<-chan string, <-chan string, <-chan bool, <-chan error, error) {
	// continuously send the command's output over the channel
	stdoutChan := make(chan string)
	stderrChan := make(chan string)
	doneChan := make(chan bool)
	errChan := make(chan error)

	session, client, err := ssh_conf.Connect()
	if err != nil {
		return stdoutChan, stderrChan, doneChan, errChan, err
	}

	closeBoth := func() {
		_ = session.Close()
		_ = client.Close()
	}

	outReader, err := session.StdoutPipe()
	if err != nil {
		closeBoth()
		return stdoutChan, stderrChan, doneChan, errChan, err
	}
	errReader, err := session.StderrPipe()
	if err != nil {
		closeBoth()
		return stdoutChan, stderrChan, doneChan, errChan, err
	}
	if err = session.Start(command); err != nil {
		closeBoth()
		return stdoutChan, stderrChan, doneChan, errChan, err
	}

	bufSize := ssh_conf.ReadBuffSize
	if bufSize <= 0 {
		bufSize = defaultBufferSize
	}
	stdoutScanner := bufio.NewReaderSize(outReader, bufSize)
	stderrScanner := bufio.NewReaderSize(errReader, bufSize)

	executeTimeout := defaultTimeout
	if len(timeout) > 0 {
		executeTimeout = timeout[0]
	}

	go func() {
		defer close(doneChan)
		defer close(errChan)
		defer closeBoth()

		ctxTimeout, cancel := context.WithTimeout(context.Background(), executeTimeout)
		defer cancel()

		scan := func(r *bufio.Reader, out chan<- string) {
			defer close(out)
			for {
				text, readErr := r.ReadString('\n')
				if text != "" {
					select {
					case out <- strings.TrimRight(text, "\n"):
					case <-ctxTimeout.Done():
						return
					}
				}
				if readErr != nil {
					return
				}
			}
		}

		var resWg sync.WaitGroup
		resWg.Add(2)
		go func() { defer resWg.Done(); scan(stdoutScanner, stdoutChan) }()
		go func() { defer resWg.Done(); scan(stderrScanner, stderrChan) }()

		res := make(chan struct{}, 1)
		go func() {
			resWg.Wait()
			res <- struct{}{}
		}()

		select {
		case <-res:
			errChan <- session.Wait()
			doneChan <- true
		case <-ctxTimeout.Done():
			errChan <- fmt.Errorf("Run Command Timeout: %w", ctxTimeout.Err())
			doneChan <- false
		}
	}()

	return stdoutChan, stderrChan, doneChan, errChan, err
}

// Run command on remote machine and returns its stdout as a string
func (ssh_conf *MakeConfig) Run(
	command string,
	timeout ...time.Duration,
) (outStr, errStr string, isTimeout bool, err error) {
	stdoutChan, stderrChan, doneChan, errChan, err := ssh_conf.Stream(command, timeout...)
	if err != nil {
		// Check if the error is from a proxy dial timeout
		if errors.Is(err, ErrProxyDialTimeout) {
			isTimeout = true
		}
		return outStr, errStr, isTimeout, err
	}
	// read from the output channel until the done signal is passed
loop:
	for {
		select {
		case isTimeout = <-doneChan:
			break loop
		case outline, ok := <-stdoutChan:
			if !ok {
				stdoutChan = nil
			}
			if outline != "" {
				outStr += outline + "\n"
			}
		case errline, ok := <-stderrChan:
			if !ok {
				stderrChan = nil
			}
			if errline != "" {
				errStr += errline + "\n"
			}
		case err = <-errChan:
		}
	}
	// return the concatenation of all signals from the output channel
	return outStr, errStr, isTimeout, err
}

// WriteFile reads size bytes from the reader and writes them to a file on the remote machine
func (ssh_conf *MakeConfig) WriteFile(reader io.Reader, size int64, etargetFile string) error {
	targetFile := filepath.Base(etargetFile)
	// Reject characters that would either inject extra SCP control records
	// (\n, \r) or terminate the filename field early (\x00). The remote-side
	// scp command is invoked through the user's shell, so etargetFile is
	// single-quoted below to neutralise shell metacharacters.
	if strings.ContainsAny(etargetFile, "\x00\n\r") || strings.ContainsAny(targetFile, "\x00\n\r") {
		return ErrInvalidTargetFile
	}

	session, client, err := ssh_conf.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()
	defer func() { _ = session.Close() }()

	w, err := session.StdinPipe()
	if err != nil {
		return err
	}

	copyF := func() error {
		_, err := fmt.Fprintln(w, "C0644", size, targetFile)
		if err != nil {
			return err
		}

		if size > 0 {
			_, err = io.Copy(w, reader)
			if err != nil {
				return err
			}
		}

		_, err = fmt.Fprint(w, "\x00")
		if err != nil {
			return err
		}

		return nil
	}

	copyErrC := make(chan error, 1)
	go func() {
		defer func() { _ = w.Close() }()
		copyErrC <- copyF()
	}()

	err = session.Run("scp -tr " + shellQuote(etargetFile))
	if err != nil {
		return err
	}

	err = <-copyErrC
	return err
}

// shellQuote returns s wrapped in POSIX single quotes so it can be passed as
// one shell word. Embedded single quotes are escaped using the
// close-quote/backslash-quote/open-quote idiom.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// Scp uploads sourceFile to remote machine like native scp console app.
func (ssh_conf *MakeConfig) Scp(sourceFile, etargetFile string) error {
	session, client, err := ssh_conf.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()
	defer func() { _ = session.Close() }()

	src, srcErr := os.Open(sourceFile)

	if srcErr != nil {
		return srcErr
	}
	defer func() { _ = src.Close() }()

	srcStat, statErr := src.Stat()

	if statErr != nil {
		return statErr
	}
	return ssh_conf.WriteFile(src, srcStat.Size(), etargetFile)
}
