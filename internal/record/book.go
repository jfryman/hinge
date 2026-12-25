package record

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Book is what the recorder has seen, one signed line each, every line naming
// the one before it. What isn't in it wasn't seen, whoever says so.
type Book struct {
	set  *Settings
	sign func(context.Context, []byte) ([]byte, error)
	f    *os.File
	all  []Entry
}

// Entry is one line. Exactly one of the last four is there.
type Entry struct {
	Seq   int       `json:"seq"`
	Prev  string    `json:"prev"`
	At    time.Time `json:"at"`
	Host  string    `json:"host"`
	Card  *Card     `json:"card,omitempty"`
	Look  *Look     `json:"look,omitempty"`
	Ring  *Ring     `json:"ring,omitempty"`
	Swap  *Done     `json:"swap,omitempty"`
	Sign  []byte    `json:"sign,omitempty"`
	hash  string
	plain []byte
}

// Done says that a snapshot was signed for this plan.
type Done struct {
	Digest string `json:"digest"`
	MR     int    `json:"mr"`
	Card   int    `json:"card"`
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (e *Entry) payload() []byte {
	c := *e
	c.Sign = nil
	raw, err := json.Marshal(c)
	if err != nil {
		panic(err)
	}
	return append([]byte("swap book v1\n"), raw...)
}

// openBook locks the book for one command and reads all of it. Two at once:
// the second one is told so. A line that is cut, changed, moved or from the
// future stops everything: then nobody knows what was seen.
func openBook(set *Settings, sign func(context.Context, []byte) ([]byte, error), now time.Time) (*Book, error) {
	if err := os.MkdirAll(set.Book, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(set.Book, "book.jsonl"), os.O_RDWR|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	b := &Book{set: set, sign: sign, f: f}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errBusy
	}
	if err := b.read(now); err != nil {
		f.Close()
		return nil, err
	}
	return b, nil
}

var errBusy = no("somebody else is being recorded right now, try again")

const (
	headMetric = "swap_record_book_head"
	maxBook    = 16 << 20
)

// whole says whether the book still has every line that Prometheus has seen
// at its end: a tail that somebody cut off is missed there.
func (b *Book) whole(heads map[string]int) error {
	for hash, n := range heads {
		if n < 1 || n > len(b.all) || b.all[n-1].hash != hash {
			return fmt.Errorf("the book has lost or changed line %d, which I had written: put it aside and begin a new one under another name", n)
		}
	}
	return nil
}

// head is the last whole line, for the metric. No lock: it only reads.
func (s *Settings) head() (seq int, hash string, err error) {
	raw, err := os.ReadFile(filepath.Join(s.Book, "book.jsonl"))
	if err != nil {
		return 0, "", err
	}
	end := bytes.LastIndexByte(raw, '\n')
	if end < 0 {
		return 0, "", nil
	}
	var e Entry
	if err := json.Unmarshal(raw[bytes.LastIndexByte(raw[:end], '\n')+1:end], &e); err != nil {
		return 0, "", err
	}
	return e.Seq, sum(e.payload()), nil
}

func (b *Book) read(now time.Time) error {
	if i, err := b.f.Stat(); err != nil || i.Size() > maxBook {
		return errors.Join(errors.New("the book is too big to read"), err)
	}
	raw, err := os.ReadFile(b.f.Name())
	if err != nil {
		return err
	}
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		return errors.New("the book's last line is cut: put the book aside and lock again")
	}
	prev := ""
	for i, line := range bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n")) {
		if len(line) == 0 && i == 0 {
			break
		}
		var e Entry
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&e); err != nil {
			return fmt.Errorf("the book's line %d can't be read", i+1)
		}
		e.plain = e.payload()
		if e.Seq != i+1 || e.Prev != prev || !ed25519.Verify(b.set.key, e.plain, e.Sign) {
			return fmt.Errorf("the book's line %d is not what I wrote", i+1)
		}
		if n := len(b.all); n > 0 && e.At.Before(b.all[n-1].At) || e.At.After(now) {
			return fmt.Errorf("the book's line %d is later than now: a clock has jumped", i+1)
		}
		e.hash = sum(e.plain)
		prev = e.hash
		b.all = append(b.all, e)
	}
	return nil
}

// add signs and writes one line, and it is on disk before anybody hears of it.
func (b *Book) add(ctx context.Context, e Entry) (*Entry, error) {
	e.Seq, e.Prev = len(b.all)+1, ""
	if n := len(b.all); n > 0 {
		e.Prev = b.all[n-1].hash
		if e.At.Before(b.all[n-1].At) {
			return nil, no("my clock went back since the last line of the book")
		}
	}
	e.plain = e.payload()
	e.hash = sum(e.plain)
	var err error
	if e.Sign, err = b.sign(ctx, e.plain); err != nil {
		return nil, err
	}
	line, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	if _, err = b.f.Write(append(line, '\n')); err == nil {
		err = b.f.Sync()
	}
	if err != nil {
		return nil, err
	}
	b.all = append(b.all, e)
	return &b.all[len(b.all)-1], nil
}

func (b *Book) close() { b.f.Close() }

// card is the host's newest scorecard that no signed swap has used up by a
// merge: the caller compares the request's age with it.
func (b *Book) card(host string) *Entry {
	for i := len(b.all) - 1; i >= 0; i-- {
		if e := &b.all[i]; e.Host == host && e.Card != nil {
			return e
		}
	}
	return nil
}
