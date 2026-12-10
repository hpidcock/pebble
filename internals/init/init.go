// Copyright (c) 2026 Canonical Ltd
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License version 3 as
// published by the Free Software Foundation.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package init

// Init must not be called from Go.
func Init()

// hasInit returns true if this program was initialised with a call to Init
func hasInit() bool

func init() {
	if !hasInit() {
		panic("wrong entrypoint: build with -ldflags='-E=github.com/canonical/pebble/internals/init.Init'")
	}
}
