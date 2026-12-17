// Copyright (Change Date see Readme), gematik GmbH
//
// Licensed under the EUPL, Version 1.2 or - as soon they will be approved by the
// European Commission – subsequent versions of the EUPL (the "Licence").
// You may not use this work except in compliance with the Licence.
//
// You find a copy of the Licence in the "Licence" file or at
// https://joinup.ec.europa.eu/collection/eupl/eupl-text-eupl-12
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the Licence is distributed on an "AS IS" basis,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either expressed or implied.
// In case of changes by gematik find details in the "Readme" file.
//
// See the Licence for the specific language governing permissions and limitations under the Licence.
//
// *******
//
// For additional notes and disclaimer from gematik and in case of changes by gematik,
// find details in the "Readme" file.

package proxy

import (
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"os"

	"github.com/gematik/zero-lab/go/pep/proxy/webui"
)

// renderer loads and executes the UI templates. The template set is the embedded default unless a
// TemplateDir is configured (os.DirFS), so a deployment can replace the UI from outside without rebuilding.
// requiredTemplates are the pages the server renders.
var requiredTemplates = []string{
	"authenticator.html", "complete.html", "denied.html", "error.html", "qr.html", "sign_in.html", "sign_out.html", "signed_out.html",
}

type renderer struct {
	tmpl *template.Template
	log  *slog.Logger
}

func newRenderer(templateDir string, log *slog.Logger) (*renderer, error) {
	fsys := webui.FS
	if templateDir != "" {
		fsys = os.DirFS(templateDir)
	}
	t, err := template.New("").ParseFS(fsys, "*.html")
	if err != nil {
		return nil, fmt.Errorf("parse templates: %w", err)
	}
	// A directory of replacements that lacks a page fails the start, not the first request for it (servers.md
	// rule 17).
	for _, name := range requiredTemplates {
		if t.Lookup(name) == nil {
			return nil, fmt.Errorf("templates: %s is missing", name)
		}
	}
	return &renderer{tmpl: t, log: log}, nil
}

// render writes the named template (by file name, e.g. "sign_in.html") with the given status + data.
func (r *renderer) render(w http.ResponseWriter, status int, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := r.tmpl.ExecuteTemplate(w, name, data); err != nil {
		r.log.Error("render template", "name", name, "error", err)
	}
}
