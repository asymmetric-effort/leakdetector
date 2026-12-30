import { defineConfig } from "vite";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { resolve, join } from "node:path";

const root = import.meta.dirname!;
const version = readFileSync(resolve(root, "../VERSION"), "utf-8").trim();
const siteUrl = "https://leakdetector.asymmetric-effort.com";
const routes = ["/", "/usage", "/configuration", "/rules", "/output"];

function seoPlugin() {
  return {
    name: "leakdetector-seo",
    closeBundle() {
      const outDir = resolve(root, "dist");
      mkdirSync(outDir, { recursive: true });
      const today = new Date().toISOString().slice(0, 10);

      // sitemap.xml
      const sitemapEntries = routes
        .map((r) => `  <url><loc>${siteUrl}${r}</loc><lastmod>${today}</lastmod></url>`)
        .join("\n");
      writeFileSync(
        join(outDir, "sitemap.xml"),
        `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${sitemapEntries}\n</urlset>\n`
      );

      // robots.txt
      writeFileSync(
        join(outDir, "robots.txt"),
        `User-agent: *\nAllow: /\n\nSitemap: ${siteUrl}/sitemap.xml\n`
      );

      // llms.txt
      writeFileSync(
        join(outDir, "llms.txt"),
        [
          "# leakdetector",
          "",
          "> A zero-dependency Go CLI tool for detecting leaked secrets and sensitive information in git repositories.",
          "",
          `## Website: ${siteUrl}`,
          "## Repository: https://github.com/asymmetric-effort/leakdetector",
          "",
          "## License: MIT",
          "## Author: Asymmetric Effort, LLC",
        ].join("\n") + "\n"
      );

      console.log(
        `Generated: sitemap.xml (${routes.length} URLs), robots.txt, llms.txt`
      );
    },
  };
}

export default defineConfig({
  define: {
    __APP_VERSION__: JSON.stringify(version),
  },
  esbuild: {
    jsxFactory: "createElement",
    jsxFragment: "Fragment",
    jsxImportSource: "@asymmetric-effort/specifyjs",
  },
  build: {
    outDir: "dist",
  },
  plugins: [seoPlugin()],
});
