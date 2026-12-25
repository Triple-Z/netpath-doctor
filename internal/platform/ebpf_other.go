//go:build !unix

package platform

import "os"

func ownerOf(os.FileInfo) (uid int, ok bool) { return 0, false }
