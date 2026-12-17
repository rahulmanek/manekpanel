package auth

import (
	"fmt"
	"math"
)

type qrVersionSpec struct {
	version    int
	dataBytes  int
	ecPerBlock int
	blocks     int
	align      []int
}

// ISO/IEC 18004 Versions 1-9 at Error Correction Level L (byte mode supports up to 230 UTF-8 bytes).
var qrLevelLSpecs = []qrVersionSpec{
	{version: 1, dataBytes: 19, ecPerBlock: 7, blocks: 1, align: nil},
	{version: 2, dataBytes: 34, ecPerBlock: 10, blocks: 1, align: []int{6, 18}},
	{version: 3, dataBytes: 55, ecPerBlock: 15, blocks: 1, align: []int{6, 22}},
	{version: 4, dataBytes: 80, ecPerBlock: 20, blocks: 1, align: []int{6, 26}},
	{version: 5, dataBytes: 108, ecPerBlock: 26, blocks: 1, align: []int{6, 30}},
	{version: 6, dataBytes: 136, ecPerBlock: 18, blocks: 2, align: []int{6, 34}},
	{version: 7, dataBytes: 156, ecPerBlock: 20, blocks: 2, align: []int{6, 22, 38}},
	{version: 8, dataBytes: 194, ecPerBlock: 24, blocks: 2, align: []int{6, 24, 42}},
	{version: 9, dataBytes: 232, ecPerBlock: 30, blocks: 2, align: []int{6, 26, 46}},
}

var (
	gfExp [512]byte
	gfLog [256]byte
)

func init() {
	v := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(v)
		gfLog[v] = byte(i)
		v <<= 1
		if v&0x100 != 0 {
			v ^= 0x11d
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func rsRemainder(data []byte, ecLen int) []byte {
	gen := []byte{1}
	for i := 0; i < ecLen; i++ {
		next := make([]byte, len(gen)+1)
		root := gfExp[i]
		for j, coef := range gen {
			next[j] ^= coef
			next[j+1] ^= gfMul(coef, root)
		}
		gen = next
	}
	rem := make([]byte, ecLen)
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[ecLen-1] = 0
		for j := 0; j < ecLen; j++ {
			rem[j] ^= gfMul(gen[j+1], factor)
		}
	}
	return rem
}

// EncodeQRMatrix encodes payload into an ISO/IEC 18004 byte-mode QR code boolean grid (true = dark module).
func EncodeQRMatrix(payload string) ([][]bool, error) {
	raw := []byte(payload)
	if len(raw) == 0 {
		return nil, fmt.Errorf("empty QR payload")
	}

	var spec *qrVersionSpec
	for i := range qrLevelLSpecs {
		if len(raw)+2 <= qrLevelLSpecs[i].dataBytes { // 4-bit mode + 8-bit char count = 1.5 -> 2 bytes overhead
			spec = &qrLevelLSpecs[i]
			break
		}
	}
	if spec == nil {
		return nil, fmt.Errorf("QR payload length %d exceeds supported capacity", len(raw))
	}

	// Build bit stream: Byte Mode (0100), 8-bit length (valid for versions 1-9), raw bytes.
	bits := make([]bool, 0, spec.dataBytes*8)
	appendBits := func(val, width int) {
		for i := width - 1; i >= 0; i-- {
			bits = append(bits, ((val>>i)&1) != 0)
		}
	}
	appendBits(0b0100, 4)
	appendBits(len(raw), 8)
	for _, b := range raw {
		appendBits(int(b), 8)
	}
	// Terminator + byte alignment + alternating 0xEC / 0x11 pad bytes.
	term := min(4, spec.dataBytes*8-len(bits))
	appendBits(0, term)
	if rem := len(bits) % 8; rem != 0 {
		appendBits(0, 8-rem)
	}
	padIdx := 0
	for len(bits) < spec.dataBytes*8 {
		if padIdx%2 == 0 {
			appendBits(0xec, 8)
		} else {
			appendBits(0x11, 8)
		}
		padIdx++
	}

	dataCodewords := make([]byte, spec.dataBytes)
	for i := 0; i < spec.dataBytes; i++ {
		var b byte
		for bit := 0; bit < 8; bit++ {
			if bits[i*8+bit] {
				b |= 1 << (7 - bit)
			}
		}
		dataCodewords[i] = b
	}

	blockSize := spec.dataBytes / spec.blocks
	dataBlocks := make([][]byte, spec.blocks)
	ecBlocks := make([][]byte, spec.blocks)
	for i := 0; i < spec.blocks; i++ {
		blk := dataCodewords[i*blockSize : (i+1)*blockSize]
		dataBlocks[i] = blk
		ecBlocks[i] = rsRemainder(blk, spec.ecPerBlock)
	}

	interleaved := make([]byte, 0, spec.dataBytes+spec.blocks*spec.ecPerBlock)
	for col := 0; col < blockSize; col++ {
		for b := 0; b < spec.blocks; b++ {
			interleaved = append(interleaved, dataBlocks[b][col])
		}
	}
	for col := 0; col < spec.ecPerBlock; col++ {
		for b := 0; b < spec.blocks; b++ {
			interleaved = append(interleaved, ecBlocks[b][col])
		}
	}

	n := 17 + 4*spec.version
	mods := make([][]bool, n)
	fn := make([][]bool, n)
	for y := 0; y < n; y++ {
		mods[y] = make([]bool, n)
		fn[y] = make([]bool, n)
	}
	setFn := func(x, y int, dark bool) {
		if x >= 0 && x < n && y >= 0 && y < n {
			mods[y][x] = dark
			fn[y][x] = true
		}
	}

	drawFinder := func(ox, oy int) {
		for dy := -1; dy <= 7; dy++ {
			for dx := -1; dx <= 7; dx++ {
				x, y := ox+dx, oy+dy
				if x < 0 || x >= n || y < 0 || y >= n {
					continue
				}
				if dx == -1 || dx == 7 || dy == -1 || dy == 7 {
					setFn(x, y, false)
					continue
				}
				dist := max(absInt(dx-3), absInt(dy-3))
				setFn(x, y, dist != 2)
			}
		}
	}
	drawFinder(0, 0)
	drawFinder(n-7, 0)
	drawFinder(0, n-7)

	// Alignment patterns (skip coordinates overlapping finder regions).
	for _, cy := range spec.align {
		for _, cx := range spec.align {
			if (cx <= 8 && cy <= 8) || (cx >= n-9 && cy <= 8) || (cx <= 8 && cy >= n-9) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					dist := max(absInt(dx), absInt(dy))
					setFn(cx+dx, cy+dy, dist != 1)
				}
			}
		}
	}

	// Timing patterns.
	for i := 8; i < n-8; i++ {
		dark := i%2 == 0
		if !fn[6][i] {
			setFn(i, 6, dark)
		}
		if !fn[i][6] {
			setFn(6, i, dark)
		}
	}

	// Dark module + reserve format info strips & version info blocks.
	setFn(8, n-8, true)
	for i := 0; i <= 8; i++ {
		if i != 6 {
			fn[8][i] = true
			fn[i][8] = true
		}
	}
	for i := n - 8; i < n; i++ {
		fn[8][i] = true
	}
	for i := n - 7; i < n; i++ {
		fn[i][8] = true
	}
	if spec.version >= 7 {
		vBits := versionInfoBits(spec.version)
		for i := 0; i < 18; i++ {
			dark := ((vBits >> i) & 1) != 0
			a, b := i/3, n-11+(i%3)
			setFn(b, a, dark)
			setFn(a, b, dark)
		}
	}

	// Place interleaved data + EC bits in standard upward/downward 2-column zig-zag.
	bitStream := make([]bool, 0, len(interleaved)*8)
	for _, cw := range interleaved {
		for bit := 7; bit >= 0; bit-- {
			bitStream = append(bitStream, ((cw>>bit)&1) != 0)
		}
	}
	bi := 0
	upward := true
	for right := n - 1; right >= 1; right -= 2 {
		if right == 6 {
			right--
		}
		for step := 0; step < n; step++ {
			y := step
			if upward {
				y = n - 1 - step
			}
			for dx := 0; dx < 2; dx++ {
				x := right - dx
				if fn[y][x] {
					continue
				}
				val := false
				if bi < len(bitStream) {
					val = bitStream[bi]
					bi++
				}
				mods[y][x] = val
			}
		}
		upward = !upward
	}

	// Select optimal mask (0..7) minimizing ISO/IEC 18004 penalty score.
	bestMask := 0
	bestScore := math.MaxInt
	var bestGrid [][]bool
	for mask := 0; mask < 8; mask++ {
		cand := applyMask(mods, fn, mask)
		writeFormatBits(cand, mask)
		score := penaltyScore(cand)
		if score < bestScore {
			bestScore = score
			bestMask = mask
			bestGrid = cand
		}
	}
	_ = bestMask
	return bestGrid, nil
}

func formatInfoBits(mask int) int {
	// EC Level L indicator = 01
	data := (0b01 << 3) | (mask & 7)
	rem := data << 10
	const gen = 0b10100110111
	for i := 14; i >= 10; i-- {
		if (rem>>i)&1 != 0 {
			rem ^= gen << (i - 10)
		}
	}
	return ((data << 10) | rem) ^ 0b101010000010010
}

func versionInfoBits(ver int) int {
	rem := ver << 12
	const gen = 0b1111100100101
	for i := 17; i >= 12; i-- {
		if (rem>>i)&1 != 0 {
			rem ^= gen << (i - 12)
		}
	}
	return (ver << 12) | rem
}

func writeFormatBits(grid [][]bool, mask int) {
	n := len(grid)
	bits := formatInfoBits(mask)
	bit := func(idx int) bool { return ((bits >> idx) & 1) != 0 }

	// Top-left copy (MSB bit 14 -> LSB bit 0)
	for i := 0; i <= 5; i++ {
		grid[8][i] = bit(14 - i)
	}
	grid[8][7] = bit(8)
	grid[8][8] = bit(7)
	grid[7][8] = bit(6)
	for i := 0; i <= 5; i++ {
		grid[5-i][8] = bit(5 - i)
	}

	// Bottom-left + top-right copies
	for i := 0; i < 7; i++ {
		grid[n-1-i][8] = bit(14 - i)
	}
	for i := 0; i < 8; i++ {
		grid[8][n-8+i] = bit(7 - i)
	}
}

func maskCond(mask, x, y int) bool {
	switch mask {
	case 0:
		return (x+y)%2 == 0
	case 1:
		return y%2 == 0
	case 2:
		return x%3 == 0
	case 3:
		return (x+y)%3 == 0
	case 4:
		return (y/2+x/3)%2 == 0
	case 5:
		return ((x*y)%2)+((x*y)%3) == 0
	case 6:
		return (((x*y)%2)+((x*y)%3))%2 == 0
	case 7:
		return (((x+y)%2)+((x*y)%3))%2 == 0
	default:
		return false
	}
}

func applyMask(base, fn [][]bool, mask int) [][]bool {
	n := len(base)
	out := make([][]bool, n)
	for y := 0; y < n; y++ {
		out[y] = make([]bool, n)
		for x := 0; x < n; x++ {
			v := base[y][x]
			if !fn[y][x] && maskCond(mask, x, y) {
				v = !v
			}
			out[y][x] = v
		}
	}
	return out
}

func penaltyScore(g [][]bool) int {
	n := len(g)
	score := 0

	// Rule 1: 5+ consecutive same-color modules in row or col.
	for y := 0; y < n; y++ {
		runH, runV := 1, 1
		for x := 1; x < n; x++ {
			if g[y][x] == g[y][x-1] {
				runH++
				if runH == 5 {
					score += 3
				} else if runH > 5 {
					score++
				}
			} else {
				runH = 1
			}
			if g[x][y] == g[x-1][y] {
				runV++
				if runV == 5 {
					score += 3
				} else if runV > 5 {
					score++
				}
			} else {
				runV = 1
			}
		}
	}

	// Rule 2: 2x2 uniform blocks.
	for y := 0; y < n-1; y++ {
		for x := 0; x < n-1; x++ {
			c := g[y][x]
			if c == g[y][x+1] && c == g[y+1][x] && c == g[y+1][x+1] {
				score += 3
			}
		}
	}

	// Rule 3: finder-like 1:1:3:1:1 + 4 light modules pattern.
	for y := 0; y < n; y++ {
		for x := 0; x <= n-11; x++ {
			if hasFinderLikeH(g, x, y) {
				score += 40
			}
			if hasFinderLikeV(g, y, x) {
				score += 40
			}
		}
	}

	// Rule 4: dark module ratio deviation from 50%.
	dark := 0
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if g[y][x] {
				dark++
			}
		}
	}
	pct := (dark * 100) / (n * n)
	prev5 := (pct / 5) * 5
	next5 := prev5 + 5
	score += min(absInt(prev5-50)/5, absInt(next5-50)/5) * 10
	return score
}

func hasFinderLikeH(g [][]bool, x, y int) bool {
	return (!g[y][x] && !g[y][x+1] && !g[y][x+2] && !g[y][x+3] &&
		g[y][x+4] && !g[y][x+5] && g[y][x+6] && g[y][x+7] && g[y][x+8] && !g[y][x+9] && g[y][x+10]) ||
		(g[y][x] && !g[y][x+1] && g[y][x+2] && g[y][x+3] && g[y][x+4] && !g[y][x+5] && g[y][x+6] &&
			!g[y][x+7] && !g[y][x+8] && !g[y][x+9] && !g[y][x+10])
}

func hasFinderLikeV(g [][]bool, x, y int) bool {
	return (!g[y][x] && !g[y+1][x] && !g[y+2][x] && !g[y+3][x] &&
		g[y+4][x] && !g[y+5][x] && g[y+6][x] && g[y+7][x] && g[y+8][x] && !g[y+9][x] && g[y+10][x]) ||
		(g[y][x] && !g[y+1][x] && g[y+2][x] && g[y+3][x] && g[y+4][x] && !g[y+5][x] && g[y+6][x] &&
			!g[y+7][x] && !g[y+8][x] && !g[y+9][x] && !g[y+10][x])
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}
