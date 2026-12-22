//go:build estddev

package openssl

// Development build only (go build -tags estddev): forgetting certificates
// the CA issued, so a device reset in estd leaves no trace in the openssl
// CA either. `openssl ca` has no command for this, so the index file and
// newcerts/ are edited directly, under the same locks as `openssl ca`.
// Never compiled into a production estd.

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strings"
)

// ForgetCertificates removes serials from the CA's database (index.txt)
// and deletes their copies in new_certs_dir, returning how many index
// lines it removed. Serials the CA doesn't know are ignored, so the call
// can be made on every CA of a rollover. A removed revocation disappears
// from the next `openssl ca -gencrl`.
func (c *CA) ForgetCertificates(ctx context.Context, serials []*big.Int) (int, error) {
	if len(serials) == 0 {
		return 0, nil
	}
	paths, err := caPaths(c.configFile)
	if err != nil {
		return 0, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	unlock, err := lockFile(filepath.Join(filepath.Dir(c.configFile), ".estd-openssl.lock"))
	if err != nil {
		return 0, fmt.Errorf("openssl: lock CA directory: %w", err)
	}
	defer unlock()

	forget := map[string]bool{}
	for _, n := range serials {
		forget[n.Text(16)] = true
	}
	data, err := os.ReadFile(paths.database)
	if err != nil {
		return 0, fmt.Errorf("openssl: read CA database: %w", err)
	}
	kept, removed, err := filterIndex(data, forget)
	if err != nil {
		return 0, err
	}
	if removed > 0 {
		info, err := os.Stat(paths.database)
		if err != nil {
			return 0, err
		}
		tmp := paths.database + ".estd-tmp"
		if err := os.WriteFile(tmp, kept, info.Mode().Perm()); err != nil {
			return 0, fmt.Errorf("openssl: write CA database: %w", err)
		}
		if err := os.Rename(tmp, paths.database); err != nil {
			os.Remove(tmp)
			return 0, fmt.Errorf("openssl: replace CA database: %w", err)
		}
	}
	// openssl names the copies <SERIAL>.pem, upper-case hex, an even number
	// of digits (a leading 00 included when openssl writes one).
	if paths.newCerts != "" {
		for _, n := range serials {
			h := strings.ToUpper(n.Text(16))
			if len(h)%2 == 1 {
				h = "0" + h
			}
			for _, name := range []string{h, "00" + h} {
				err := os.Remove(filepath.Join(paths.newCerts, name+".pem"))
				if err != nil && !errors.Is(err, fs.ErrNotExist) {
					return removed, fmt.Errorf("openssl: remove issued copy: %w", err)
				}
			}
		}
	}
	return removed, nil
}

// filterIndex drops the lines of an openssl index.txt whose serial (the
// fourth tab-separated field, hex) is in forget (lower-case hex, no
// leading zeros).
func filterIndex(data []byte, forget map[string]bool) ([]byte, int, error) {
	var out bytes.Buffer
	removed := 0
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		f := strings.Split(line, "\t")
		if len(f) >= 4 {
			n, ok := new(big.Int).SetString(f[3], 16)
			if ok && forget[n.Text(16)] {
				removed++
				continue
			}
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}
	if err := sc.Err(); err != nil {
		return nil, 0, fmt.Errorf("openssl: read CA database: %w", err)
	}
	return out.Bytes(), removed, nil
}

type opensslPaths struct{ database, newCerts string }

// caPaths reads database and new_certs_dir of the default CA section from
// an openssl.cnf, expanding $dir / ${dir} (the only variable estd's
// example and dev configs use) and paths relative to the file.
func caPaths(configFile string) (opensslPaths, error) {
	sec, name, err := defaultCASection(configFile)
	if err != nil {
		return opensslPaths{}, err
	}
	expand := func(v string) (string, error) {
		v = strings.NewReplacer("${dir}", sec["dir"], "$dir", sec["dir"]).Replace(v)
		if strings.Contains(v, "$") {
			return "", fmt.Errorf("openssl: %s: can't expand %q (only $dir is supported)", configFile, v)
		}
		if v != "" && !filepath.IsAbs(v) {
			v = filepath.Join(filepath.Dir(configFile), v)
		}
		return v, nil
	}
	var p opensslPaths
	if p.database, err = expand(sec["database"]); err != nil {
		return p, err
	}
	if p.database == "" {
		return p, fmt.Errorf("openssl: %s: section [%s] has no database", configFile, name)
	}
	if p.newCerts, err = expand(sec["new_certs_dir"]); err != nil {
		return p, err
	}
	return p, nil
}

// defaultCASection reads an openssl.cnf and returns the settings of the
// section [ca] default_ca names, and its name.
func defaultCASection(configFile string) (map[string]string, string, error) {
	data, err := os.ReadFile(configFile)
	if err != nil {
		return nil, "", fmt.Errorf("openssl: read %s: %w", configFile, err)
	}
	sections := map[string]map[string]string{}
	cur := ""
	for _, raw := range strings.Split(string(data), "\n") {
		line := raw
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			cur = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if sections[cur] == nil {
			sections[cur] = map[string]string{}
		}
		sections[cur][strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	name := sections["ca"]["default_ca"]
	sec := sections[name]
	if name == "" || sec == nil {
		return nil, "", fmt.Errorf("openssl: %s: no [ca] default_ca section", configFile)
	}
	return sec, name, nil
}
