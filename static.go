package main

import (
	"embed"
	"io/fs"
	"os"
	"path/filepath"
)

// staticFiles adalah salinan folder static/ (UI web) yang ditanam ke dalam
// binary, sehingga classroot tetap jalan dari folder mana pun walaupun
// folder static/ tidak ikut terpasang di samping binary.
//
//go:embed static
var staticFiles embed.FS

func embeddedStatic() fs.FS {
	sub, err := fs.Sub(staticFiles, "static")
	if err != nil {
		panic(err) // tidak mungkin: path konstan dan valid
	}
	return sub
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// resolveStaticDir memilih sumber file statis bila -static tidak diisi:
// ./static/ di folder aktif, lalu static/ di samping executable, lalu
// salinan yang tertanam di binary. Mengembalikan keterangan sumber yang
// dipakai untuk ditampilkan di CLI.
func resolveStaticDir(dir string) (string, fs.FS) {
	if dir != "./static/" && dir != "./static" {
		return dir, nil
	}
	if isDir(dir) {
		return dir, nil
	}
	if exePath, err := os.Executable(); err == nil {
		exeStatic := filepath.Join(filepath.Dir(exePath), "static")
		if isDir(exeStatic) {
			return exeStatic, nil
		}
	}
	return "", embeddedStatic()
}
