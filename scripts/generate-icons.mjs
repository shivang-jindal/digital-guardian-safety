// Dependency-free generator for the packaging icons referenced in package.json.
// Produces a 256x256 PNG, a PNG-backed ICO, and an ICNS from the same pixels.
import { mkdirSync, writeFileSync } from 'node:fs'
import { deflateSync } from 'node:zlib'
import { join } from 'node:path'

const SIZE = 256
const RADIUS = 48
const SCALE = 22
const GLYPH = ['1111111', '1000001', '1000001', '1000001', '0100010', '0010100', '0001000']

const CRC_TABLE = (() => {
  const table = new Uint32Array(256)
  for (let n = 0; n < 256; n += 1) {
    let c = n
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1
    table[n] = c >>> 0
  }
  return table
})()

function crc32(buffer) {
  let crc = 0xffffffff
  for (const byte of buffer) crc = CRC_TABLE[(crc ^ byte) & 0xff] ^ (crc >>> 8)
  return (crc ^ 0xffffffff) >>> 0
}

function chunk(type, data) {
  const length = Buffer.alloc(4)
  length.writeUInt32BE(data.length)
  const name = Buffer.from(type, 'ascii')
  const crc = Buffer.alloc(4)
  crc.writeUInt32BE(crc32(Buffer.concat([name, data])))
  return Buffer.concat([length, name, data, crc])
}

function inRoundedRect(x, y) {
  const cx = x < RADIUS ? RADIUS : x > SIZE - 1 - RADIUS ? SIZE - 1 - RADIUS : x
  const cy = y < RADIUS ? RADIUS : y > SIZE - 1 - RADIUS ? SIZE - 1 - RADIUS : y
  return (x - cx) ** 2 + (y - cy) ** 2 <= RADIUS ** 2
}

function pixels() {
  const raw = Buffer.alloc((SIZE * 4 + 1) * SIZE)
  const glyphX = Math.floor((SIZE - GLYPH[0].length * SCALE) / 2)
  const glyphY = Math.floor((SIZE - GLYPH.length * SCALE) / 2)
  for (let y = 0; y < SIZE; y += 1) {
    const offset = y * (SIZE * 4 + 1)
    raw[offset] = 0 // PNG filter: none
    for (let x = 0; x < SIZE; x += 1) {
      const i = offset + 1 + x * 4
      if (!inRoundedRect(x, y)) continue
      const t = (x + y) / (2 * SIZE)
      const r = Math.round(79 + (122 - 79) * t)
      const g = Math.round(209 + (162 - 209) * t)
      const b = Math.round(197 + (255 - 197) * t)
      const gx = Math.floor((x - glyphX) / SCALE)
      const gy = Math.floor((y - glyphY) / SCALE)
      const white =
        gx >= 0 && gy >= 0 && gy < GLYPH.length && gx < GLYPH[gy].length && GLYPH[gy][gx] === '1'
      raw[i] = white ? 255 : r
      raw[i + 1] = white ? 255 : g
      raw[i + 2] = white ? 255 : b
      raw[i + 3] = 255
    }
  }
  return raw
}

const ihdr = Buffer.alloc(13)
ihdr.writeUInt32BE(SIZE, 0)
ihdr.writeUInt32BE(SIZE, 4)
ihdr[8] = 8
ihdr[9] = 6
const png = Buffer.concat([
  Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
  chunk('IHDR', ihdr),
  chunk('IDAT', deflateSync(pixels(), { level: 9 })),
  chunk('IEND', Buffer.alloc(0)),
])

const icoHeader = Buffer.alloc(6)
icoHeader.writeUInt16LE(0, 0)
icoHeader.writeUInt16LE(1, 2)
icoHeader.writeUInt16LE(1, 4)
const icoEntry = Buffer.alloc(16)
icoEntry.writeUInt16LE(1, 4)
icoEntry.writeUInt16LE(32, 6)
icoEntry.writeUInt32LE(png.length, 8)
icoEntry.writeUInt32LE(22, 12)
const ico = Buffer.concat([icoHeader, icoEntry, png])

const icnsEntry = Buffer.concat([
  Buffer.from('ic08', 'ascii'),
  (() => {
    const length = Buffer.alloc(4)
    length.writeUInt32BE(8 + png.length)
    return length
  })(),
  png,
])
const icnsTotal = Buffer.alloc(4)
icnsTotal.writeUInt32BE(8 + icnsEntry.length)
const icns = Buffer.concat([Buffer.from('icns', 'ascii'), icnsTotal, icnsEntry])

const target = join(process.cwd(), 'build-resources')
mkdirSync(target, { recursive: true })
writeFileSync(join(target, 'icon.png'), png)
writeFileSync(join(target, 'icon.ico'), ico)
writeFileSync(join(target, 'icon.icns'), icns)
console.log(
  `[icons] wrote icon.png (${png.length} bytes), icon.ico (${ico.length} bytes), icon.icns (${icns.length} bytes)`,
)
