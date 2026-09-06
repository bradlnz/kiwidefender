// Package assets embeds the repository's shared KiwiDefender brand asset.
package assets

import _ "embed"

//go:embed kiwidefender-logo.webp
var Logo []byte
