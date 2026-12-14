package web

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"sync"
)

var AssetVersion = sync.OnceValue(func() string {
	h := sha256.New()
	_ = fs.WalkDir(assetsFS, "assets", func(path string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		data, err := assetsFS.ReadFile(path)
		if err != nil {
			return err
		}
		h.Write([]byte(path))
		h.Write(data)
		return nil
	})
	return fmt.Sprintf("%x", h.Sum(nil)[:8])
})
