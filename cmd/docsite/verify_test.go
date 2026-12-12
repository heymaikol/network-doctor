package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// builtSite writes a minimal rendered site: a landing page, one document, and a
// stylesheet, all at base, plus the files a crawler needs. base is "" for a site
// served from the root of its own domain and /<repo> for a github.io project
// page, and every link in here is written the way that site would write it.
func builtFixture(t *testing.T, base string, pages map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	all := map[string]string{
		"index.html":                      `<link href="` + base + `/assets/style.css"><a href="` + base + `/wiki/Getting-Started/">Start</a><video poster="` + base + `/assets/hero-poster.png"><source src="` + base + `/assets/hero.mp4" type="video/mp4"></video>`,
		"wiki/Getting-Started/index.html": `<h1 id="getting-started">Start</h1><a href="` + base + `/">Home</a>`,
		"assets/style.css":                "body{}\n",
		"assets/hero.mp4":                 "mp4",
		"assets/hero-poster.png":          "png",
		"sitemap.xml":                     `<urlset/>`,
		"robots.txt":                      "User-agent: *\n",
		"404.html":                        `<h1>Page not found</h1>`,
	}
	for path, content := range pages {
		all[path] = content
	}
	for path, content := range all {
		if err := writeFile(filepath.Join(dir, filepath.FromSlash(path)), content); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// Both shapes of site verify: the root of a custom domain, which is what this
// project publishes, and a project page under a base path.
func TestVerifyAcceptsAWorkingSite(t *testing.T) {
	for _, base := range []string{"", "/network-doctor"} {
		t.Run("baseurl "+base, func(t *testing.T) {
			for _, quote := range []string{`"`, `'`} {
				page := `<a href=QUOTE` + base + `/wiki/Getting-Started/QUOTE>Start</a><video poster=QUOTE` + base + `/assets/hero-poster.pngQUOTE><source src=QUOTE` + base + `/assets/hero.mp4QUOTE></video>`
				page += `<picture><source srcset=QUOTE` + base + `/assets/logo.webpQUOTE type="image/webp"></picture>`
				page = strings.ReplaceAll(page, "QUOTE", quote)
				if err := verify(builtFixture(t, base, map[string]string{"index.html": page, "assets/logo.webp": "webp"}), base); err != nil {
					t.Fatalf("a working site with %s quotes failed verification: %v", quote, err)
				}
			}
		})
	}
}

func TestReferenceQuotesMustMatch(t *testing.T) {
	for _, tc := range []struct{ attribute, want string }{
		{`poster="/assets/hero's.png"`, "/assets/hero's.png"},
		{`src='/assets/hero"s.mp4'`, `/assets/hero"s.mp4`},
		{`href="/missing/'`, ""},
		{`poster='/missing.png"`, ""},
	} {
		matches := refRE.FindStringSubmatch(tc.attribute)
		if tc.want == "" {
			if matches != nil {
				t.Errorf("mismatched delimiters in %s matched %q", tc.attribute, matches)
			}
		} else if matches == nil || matches[1]+matches[2] != tc.want {
			t.Errorf("%s matched %q, want %q", tc.attribute, matches, tc.want)
		}
	}
}

// Each case is breakage that only exists once the site is rendered, which is
// why it is checked against the built bytes rather than the sources.
func TestVerifyRejectsASiteThatWouldNotWork(t *testing.T) {
	for _, tc := range []struct {
		name, base, path, content, want string
	}{
		{
			// The failure mode of a project page: an absolute link
			// without the base path goes to the account's root site.
			name: "link that dropped the project base path", base: "/network-doctor",
			path: "index.html", content: `<a href="/wiki/Getting-Started/">Start</a>`,
			want: "missing the /network-doctor base path",
		},
		{
			name: "picture source not served", base: "",
			path: "index.html", content: `<picture><source srcset="/assets/missing.webp" type="image/webp"></picture>`,
			want: "which the site does not serve",
		},
		{
			name: "asset that dropped the project base path", base: "/network-doctor",
			path: "index.html", content: `<link href="/assets/style.css">`,
			want: "missing the /network-doctor base path",
		},
		{
			// The failure mode of the move to a custom domain: a link left
			// over from the project page prefixes a path the root site has
			// nothing at.
			name: "link still carrying the old project base path", base: "",
			path: "index.html", content: `<a href="/network-doctor/wiki/Getting-Started/">Start</a>`,
			want: "which the site does not serve",
		},
		{
			name: "asset still carrying the old project base path", base: "",
			path: "index.html", content: `<link href="/network-doctor/assets/style.css">`,
			want: "which the site does not serve",
		},
		{
			name: "link to a page the site never built", base: "/network-doctor",
			path: "index.html", content: `<a href="/network-doctor/wiki/Retired/">Gone</a>`,
			want: "which the site does not serve",
		},
		{
			name: "missing video", base: "",
			path: "index.html", content: `<video><source src="/assets/missing.mp4" type="video/mp4"></video>`,
			want: "which the site does not serve",
		},
		{
			name: "missing poster", base: "",
			path: "index.html", content: `<video poster="/assets/missing.png"></video>`,
			want: "which the site does not serve",
		},
		{
			name: "missing single-quoted poster", base: "",
			path: "index.html", content: `<video poster='/assets/missing.png'></video>`,
			want: "which the site does not serve",
		},
		{
			name: "single-quoted poster without base path", base: "/network-doctor",
			path: "index.html", content: `<video poster='/assets/hero-poster.png'></video>`,
			want: "missing the /network-doctor base path",
		},
		{
			name: "missing single-quoted link", base: "",
			path: "index.html", content: `<a href='/missing/'>Gone</a>`,
			want: "which the site does not serve",
		},
		{
			name: "missing single-quoted source", base: "",
			path: "index.html", content: `<source src='/assets/missing.mp4'>`,
			want: "which the site does not serve",
		},
		{
			name: "poster that dropped the project base path", base: "/network-doctor",
			path: "index.html", content: `<video poster="/assets/hero-poster.png"></video>`,
			want: "missing the /network-doctor base path",
		},
		{
			name: "link to an anchor that moved", base: "",
			path: "index.html", content: `<a href="/wiki/Getting-Started/#renamed">Gone</a>`,
			want: "not an id on that page",
		},
		{
			name: "same-page anchor that does not exist", base: "",
			path: "index.html", content: `<a href="#nowhere">Skip</a>`,
			want: "not an id on this page",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := verify(builtFixture(t, tc.base, map[string]string{tc.path: tc.content}), tc.base)
			if err == nil {
				t.Fatal("verification passed; the site would have deployed broken")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not explain %q", err, tc.want)
			}
		})
	}
}

// robots.txt is the crawler policy for the whole domain now that the site is
// served from its root, and the site's default layout would turn it into a web
// page no crawler can read.
func TestVerifyRejectsCrawlerFilesRenderedAsPages(t *testing.T) {
	for _, plain := range []string{"robots.txt", "sitemap.xml"} {
		t.Run(plain, func(t *testing.T) {
			dir := builtFixture(t, "", map[string]string{plain: "<!doctype html>\n<html><body>policy</body></html>"})
			err := verify(dir, "")
			if err == nil || !strings.Contains(err.Error(), "layout: none") {
				t.Fatalf("verify with %s rendered as a page returned %v, want a failure naming the fix", plain, err)
			}
		})
	}
}

func TestVerifyRejectsAnIncompleteBuild(t *testing.T) {
	for _, missing := range []string{"sitemap.xml", "robots.txt", "index.html", "404.html"} {
		t.Run("no "+missing, func(t *testing.T) {
			dir := builtFixture(t, "", nil)
			if err := os.Remove(filepath.Join(dir, missing)); err != nil {
				t.Fatal(err)
			}
			err := verify(dir, "")
			if err == nil || !strings.Contains(err.Error(), missing) {
				t.Fatalf("verify without %s returned %v, want a failure naming it", missing, err)
			}
		})
	}
}

func TestVerifyRejectsADirectoryAsTheRoot404Page(t *testing.T) {
	dir := builtFixture(t, "", nil)
	path := filepath.Join(dir, "404.html")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(filepath.Join(path, "index.html"), "<h1>Page not found</h1>"); err != nil {
		t.Fatal(err)
	}
	if err := verify(dir, ""); err == nil || !strings.Contains(err.Error(), "/404.html is not a regular file") {
		t.Fatalf("expected a directory at /404.html to be rejected, got: %v", err)
	}
}
