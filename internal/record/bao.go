package record

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// Bao is OpenBao: the login of this program, its signing key (which never
// leaves it), its certificate for one look, its token for the forge.
type Bao struct {
	set *Settings
	hc  *http.Client
	now func() time.Time

	token string
	until time.Time
}

func (b *Bao) call(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(b.set.Bao.URL, "/")+"/v1/"+path, body)
	if err != nil {
		return err
	}
	if b.token != "" {
		req.Header.Set("X-Vault-Token", b.token)
	}
	return fetch(b.hc, req, b.now, out)
}

// fetch sends one request and takes the whole JSON answer or nothing. It also
// holds the sender's clock against ours.
func fetch(hc *http.Client, req *http.Request, now func() time.Time, out any) error {
	what := req.Method + " " + req.URL.Host + req.URL.Path
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", what, errors.Unwrap(err))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil || len(raw) > maxAnswer {
		return fmt.Errorf("%s: the answer is cut or too long", what)
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%s: HTTP %d", what, resp.StatusCode)
	}
	if t, err := http.ParseTime(resp.Header.Get("Date")); err != nil {
		return fmt.Errorf("%s: no time in the answer", what)
	} else if d := now().Sub(t); d > maxSkew || d < -maxSkew {
		return fmt.Errorf("%s: its clock is %s away from mine", what, d.Round(time.Second))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("%s: the answer is cut or not JSON", what)
	}
	return nil
}

func (b *Bao) login(ctx context.Context) error {
	if b.token != "" && b.now().Before(b.until) {
		return nil
	}
	jwt, err := os.ReadFile(b.set.Bao.JWTFile)
	if err != nil {
		return err
	}
	b.token = ""
	var out struct {
		Auth struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int    `json:"lease_duration"`
		} `json:"auth"`
	}
	if err := b.call(ctx, "POST", "auth/"+b.set.Bao.Auth+"/login", map[string]string{"role": b.set.Bao.Role, "jwt": strings.TrimSpace(string(jwt))}, &out); err != nil {
		return err
	}
	if out.Auth.ClientToken == "" {
		return errors.New("OpenBao: no login")
	}
	b.token, b.until = out.Auth.ClientToken, b.now().Add(time.Duration(out.Auth.LeaseDuration)*time.Second/2)
	return nil
}

// Logout gives the login back.
func (b *Bao) Logout(ctx context.Context) {
	if b.token != "" {
		_ = b.call(ctx, "POST", "auth/token/revoke-self", nil, nil)
		b.token = ""
	}
}

// Sign has OpenBao sign, and checks the signature with the key that the areas
// name: a signature of another key is worth nothing and is found out here.
func (b *Bao) Sign(ctx context.Context, payload []byte) ([]byte, error) {
	if err := b.login(ctx); err != nil {
		return nil, err
	}
	var out struct {
		Data struct {
			Signature string `json:"signature"`
		} `json:"data"`
	}
	if err := b.call(ctx, "POST", b.set.Bao.Sign, map[string]string{"input": base64.StdEncoding.EncodeToString(payload)}, &out); err != nil {
		return nil, err
	}
	sig, err := base64.StdEncoding.DecodeString(out.Data.Signature[strings.LastIndex(out.Data.Signature, ":")+1:])
	if err != nil || !ed25519.Verify(b.set.key, payload, sig) {
		return nil, errors.New("OpenBao signed with another key than the settings name")
	}
	return sig, nil
}

func (b *Bao) SignSSH(ctx context.Context, public string) (string, error) {
	if err := b.login(ctx); err != nil {
		return "", err
	}
	var out struct {
		Data struct {
			SignedKey string `json:"signed_key"`
		} `json:"data"`
	}
	if err := b.call(ctx, "POST", b.set.Bao.SSH, map[string]string{"public_key": public, "valid_principals": b.set.SSH.User}, &out); err != nil {
		return "", err
	}
	if out.Data.SignedKey == "" {
		return "", errors.New("OpenBao: no certificate")
	}
	return out.Data.SignedKey, nil
}

func (b *Bao) forgeToken(ctx context.Context) (string, error) {
	if err := b.login(ctx); err != nil {
		return "", err
	}
	var out struct {
		Data struct {
			Data map[string]string `json:"data"`
		} `json:"data"`
	}
	if err := b.call(ctx, "GET", b.set.Bao.Token, nil, &out); err != nil {
		return "", err
	}
	if out.Data.Data["token"] == "" {
		return "", errors.New("OpenBao: no forge token")
	}
	return out.Data.Data["token"], nil
}
