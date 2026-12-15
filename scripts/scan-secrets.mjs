// Release gate: fail if a credential-looking string reaches the renderer bundle.
// This is intentionally conservative and explainable - it is a gate, not a proof.
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'

const ROOTS = ['dist', 'src']
const EXTENSIONS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.css', '.html', '.json'])
const RULES = [
  { name: 'Google API key', re: /AIza[0-9A-Za-z_-]{20,}/g },
  { name: 'OpenAI-style key', re: /sk-[A-Za-z0-9_-]{20,}/g },
  { name: 'Private key block', re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/g },
  { name: 'Meta access token', re: /EAACEdEose0cBA[A-Za-z0-9]+/g },
  { name: 'assigned credential literal', re: /(api[_-]?key|secret|password|access[_-]?token)\s*[:=]\s*["'][^"'\n]{12,}["']/gi },
]

function walk(dir, out = []) {
  try {
    for (const entry of readdirSync(dir)) {
      const full = join(dir, entry)
      if (statSync(full).isDirectory()) walk(full, out)
      else if (EXTENSIONS.has(full.slice(full.lastIndexOf('.')))) out.push(full)
    }
  } catch {
    // A missing dist/ is fine before the first build.
  }
  return out
}

const files = ROOTS.flatMap((root) => walk(root))
const hits = []
for (const file of files) {
  let text
  try {
    text = readFileSync(file, 'utf8')
  } catch {
    continue
  }
  for (const rule of RULES) {
    for (const match of text.matchAll(rule.re)) {
      hits.push(`${relative(process.cwd(), file)}: ${rule.name}: ${match[0].slice(0, 24)}...`)
    }
  }
}

if (hits.length > 0) {
  console.error('[scan:secrets] FAILED - credential-looking values found:')
  for (const hit of hits) console.error(`  - ${hit}`)
  process.exit(1)
}

console.log(`[scan:secrets] clean - scanned ${files.length} files across ${ROOTS.join(', ')}`)
