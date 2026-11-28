package mail

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"mime"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/wneessen/go-mail"
	"jms2c/internal/config"
)

// Sender is the transport for outbound emails.
type Sender interface {
	Send(ctx context.Context, msg *Message) (detail string, err error)
	Configured() bool
	Kind() string
}

// Message is the unified payload for all senders.
type Message struct {
	To, Template, Subject, Text, HTML string
	FromAddress, FromName             string
	// MessageID is the persisted outbox Message-ID (without angle brackets).
	// It lets DSNs match the outbox row that produced the bounce.
	MessageID string
	// OutboxID names the local .eml file when the file sender is active. The
	// recipient address is deliberately not part of the file name.
	OutboxID int64
}

// fileSender writes emails as .eml files when SMTP is not configured.
type fileSender struct {
	dataDir string
	log     logger
}

func newFileSender(dataDir string, log logger) *fileSender {
	return &fileSender{dataDir: dataDir, log: log}
}

func (f *fileSender) Configured() bool { return false }
func (f *fileSender) Kind() string     { return "file" }

func (f *fileSender) Send(ctx context.Context, msg *Message) (string, error) {
	mailDir := filepath.Join(f.dataDir, "mail")
	if err := os.MkdirAll(mailDir, 0o700); err != nil {
		return "", fmt.Errorf("create mail dir: %w", err)
	}

	ts := time.Now().UTC().Format("20060102T150405")
	fname := fmt.Sprintf("%s-%s-%s.eml", ts, emlFileID(msg.OutboxID), msg.Template)
	path := filepath.Join(mailDir, fname)

	content := buildEML(msg)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		return "", fmt.Errorf("write eml: %w", err)
	}

	f.log.Info("wrote eml", "path", path, "template", msg.Template)
	return path, nil
}

// emlFileID returns an outbox ID plus a random suffix so concurrent sends for
// the same template never collide and the recipient address never appears in a
// file name.
func emlFileID(outboxID int64) string {
	var raw [6]byte
	if _, err := rand.Read(raw[:]); err != nil {
		if outboxID > 0 {
			return fmt.Sprintf("%d-%d", outboxID, time.Now().UnixNano())
		}
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	random := hex.EncodeToString(raw[:])
	if outboxID > 0 {
		return fmt.Sprintf("%d-%s", outboxID, random)
	}
	return random
}

func buildEML(msg *Message) string {
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s <%s>\r\n", headerSafe(msg.FromName), headerSafe(msg.FromAddress))
	fmt.Fprintf(&b, "To: %s\r\n", headerSafe(msg.To))
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("UTF-8", headerSafe(msg.Subject)))
	if id := cleanMessageID(msg.MessageID); id != "" {
		fmt.Fprintf(&b, "Message-ID: <%s>\r\n", id)
	}
	fmt.Fprint(&b, "MIME-Version: 1.0\r\n")
	fmt.Fprint(&b, "Content-Type: multipart/alternative; boundary=boundary-jms2c\r\n")
	fmt.Fprint(&b, "\r\n")
	fmt.Fprint(&b, "--boundary-jms2c\r\n")
	fmt.Fprint(&b, "Content-Type: text/plain; charset=UTF-8\r\n")
	fmt.Fprint(&b, "\r\n")
	fmt.Fprint(&b, msg.Text)
	fmt.Fprint(&b, "\r\n\r\n")
	fmt.Fprint(&b, "--boundary-jms2c\r\n")
	fmt.Fprint(&b, "Content-Type: text/html; charset=UTF-8\r\n")
	fmt.Fprint(&b, "\r\n")
	fmt.Fprint(&b, msg.HTML)
	fmt.Fprint(&b, "\r\n\r\n")
	fmt.Fprint(&b, "--boundary-jms2c--\r\n")
	return b.String()
}

// smtpSender sends via go-mail.
type smtpSender struct {
	cfg      *config.SMTPConfig
	log      logger
	password string
}

func newSMTPSender(cfg *config.SMTPConfig, log logger) *smtpSender {
	return &smtpSender{cfg: cfg, log: log}
}

func (s *smtpSender) Configured() bool { return true }
func (s *smtpSender) Kind() string     { return "smtp" }

func (s *smtpSender) Send(ctx context.Context, msg *Message) (string, error) {
	m := mail.NewMsg()
	if err := m.FromFormat(msg.FromName, msg.FromAddress); err != nil {
		return "", fmt.Errorf("from: %w", err)
	}
	if err := m.To(msg.To); err != nil {
		return "", fmt.Errorf("to: %w", err)
	}
	m.Subject(msg.Subject)
	if id := cleanMessageID(msg.MessageID); id != "" {
		m.SetMessageIDWithValue(id)
	}
	m.SetBodyString(mail.TypeTextPlain, msg.Text)
	m.AddAlternativeString(mail.TypeTextHTML, msg.HTML)

	c, err := s.client(ctx)
	if err != nil {
		return "", fmt.Errorf("smtp client: %w", err)
	}
	defer func() { _ = c.Close() }()

	if err := c.DialAndSendWithContext(ctx, m); err != nil {
		return "", fmt.Errorf("smtp send: %w", err)
	}
	return "sent", nil
}

func (s *smtpSender) client(ctx context.Context) (*mail.Client, error) {
	opts := []mail.Option{
		mail.WithPort(s.cfg.Port),
		mail.WithTimeout(s.cfg.Timeout.Duration()),
	}
	switch s.cfg.TLS {
	case "implicit":
		opts = append(opts, mail.WithSSL())
	case "none":
		opts = append(opts, mail.WithTLSPolicy(mail.NoTLS))
	default:
		if s.cfg.AllowInsecure {
			opts = append(opts, mail.WithTLSPolicy(mail.TLSOpportunistic))
		} else {
			opts = append(opts, mail.WithTLSPolicy(mail.TLSMandatory))
		}
	}
	c, err := mail.NewClient(s.cfg.Host, opts...)
	if err != nil {
		return nil, err
	}
	if s.cfg.Username != "" {
		c.SetSMTPAuth(mail.SMTPAuthPlain)
		c.SetUsername(s.cfg.Username)
		c.SetPassword(s.password)
	}
	return c, nil
}

func headerSafe(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

// cleanMessageID strips optional angle brackets and whitespace so senders can
// add exactly one pair when writing the header.
func cleanMessageID(id string) string {
	return strings.Trim(strings.TrimSpace(id), "<>")
}
