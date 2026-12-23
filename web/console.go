package web

import (
	"embed"
	"io/fs"
)

// Keep the supervised console and its tenant-aware transport in the same
// build as the server. No local static directory or review material is used.
//
//go:embed static/index.html static/*.css static/*.js static/fonts/*.ttf
//go:embed brand/favicon.svg brand/favicon-32.png brand/apple-touch-icon.png brand/sign-in-art.jpg
//go:embed brand/site.webmanifest brand/icon-192.png brand/icon-512.png
var consoleFiles embed.FS

func ConsoleFiles() (static, brand fs.FS) {
	static, err := fs.Sub(consoleFiles, "static")
	if err != nil {
		panic(err)
	}
	brand, err = fs.Sub(consoleFiles, "brand")
	if err != nil {
		panic(err)
	}
	return static, brand
}
