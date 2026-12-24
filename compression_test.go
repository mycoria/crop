package crop

import (
	"bytes"
	"compress/flate"
	"crypto/cipher"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/pierrec/lz4/v4"
)

// allCompressionTypes are the types that a caller can ask for, and
// streamCompressionTypes those that a stream can name.
var (
	allCompressionTypes = []CompressionType{
		CompressionTypeDeflate, CompressionTypeAuto,
		CompressionTypeLZ4, CompressionTypeLZ4HC, CompressionTypeAutoLZ4, CompressionTypeAutoLZ4HC,
	}
	streamCompressionTypes = []CompressionType{CompressionTypeDeflate, CompressionTypeLZ4}
)

// randomData returns n bytes that do not compress, the same for each seed.
func randomData(seed string, n int) []byte {
	shake := sha3.NewSHAKE128()
	_, _ = shake.Write([]byte(seed))
	b := make([]byte, n)
	_, _ = shake.Read(b)
	return b
}

// textData returns n bytes of words in a random order, which compress to
// between a tenth and a half.
func textData(n int) []byte {
	words := strings.Fields("the storage cipher seals data at rest as a stream of chunks which a reader opens one at a time")
	var b bytes.Buffer
	for _, r := range randomData("text", n/2+1) {
		b.WriteString(words[int(r)%len(words)])
		b.WriteByte(' ')
	}
	return b.Bytes()[:n]
}

// mixedData returns n bytes in which parts that compress alternate with parts
// that do not, in pieces of 1 byte to 300 KB.
func mixedData(n int) []byte {
	b := make([]byte, 0, n)
	for i, size := 0, 1; len(b) < n; i, size = i+1, size*7%300_007+1 {
		size = min(size, n-len(b))
		switch i % 3 {
		case 0:
			b = append(b, randomData(strconv.Itoa(i), size)...)
		case 1:
			b = append(b, make([]byte, size)...)
		default:
			b = append(b, textData(size)...)
		}
	}
	return b
}

// compressionData are the kinds of data that the tests compress.
var compressionData = map[string]func(n int) []byte{
	"text":   textData,
	"zeros":  func(n int) []byte { return make([]byte, n) },
	"random": func(n int) []byte { return randomData("data", n) },
	"mixed":  mixedData,
}

// checkCompressed seals the data with the compression type, which must not
// leave the decision to the writer, written in pieces of the size, and checks
// that every opener returns the data, and the metadata with the compression
// that the stream names.
func checkCompressed(t *testing.T, sc StorageCipher, compression CompressionType, data []byte, piece int) (sealed []byte) {
	t.Helper()

	ad := []byte("item-1")
	created := time.Unix(1, 0).UTC()
	var buf bytes.Buffer
	w, err := sc.NewWriter(&buf, ad, &StorageInfo{Created: created, Name: "a.txt", Compression: compression})
	if err != nil {
		t.Fatal(err)
	}
	for p := range slices.Chunk(data, piece) {
		if n, err := w.Write(p); n != len(p) || err != nil {
			t.Fatalf("Write returned %d of %d, %v", n, len(p), err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	opened, info, err := openStorageEvery(t, sc, buf.Bytes(), ad)
	if err != nil || !bytes.Equal(opened, data) {
		t.Fatalf("%d bytes in pieces of %d: opened %d bytes, %v", len(data), piece, len(opened), err)
	}
	if want := (&StorageInfo{Created: created, Name: "a.txt", Compression: compression.inStream()}); !reflect.DeepEqual(info, want) {
		t.Fatalf("opened metadata %+v, want %+v", info, want)
	}
	return buf.Bytes()
}

// TestStorageCompression_RoundTrip checks that every opener returns the data
// of a compressed stream, for data of every kind, of sizes around those of a
// chunk and of a frame's most data, and written in pieces of every size.
func TestStorageCompression_RoundTrip(t *testing.T) {
	t.Parallel()

	type stream struct {
		cipher      CipherType
		compression CompressionType
	}
	streams := make([]stream, 0, 2+len(allCipherTypes))
	streams = append(streams, stream{CipherTypeAES256GCM, CompressionTypeLZ4}, stream{CipherTypeAES256GCM, CompressionTypeLZ4HC})
	for _, ct := range allCipherTypes {
		streams = append(streams, stream{ct, CompressionTypeDeflate})
	}
	for _, s := range streams {
		for kind, dataOf := range compressionData {
			t.Run(fmt.Sprintf("%s/%s/%s", s.cipher, s.compression, kind), func(t *testing.T) {
				t.Parallel()

				sc := newStorageCipher(t, s.cipher)
				for _, size := range []int{
					0, 1, storageFrameHeaderSize, storageFrameMinRoom - 1, storageFrameMinRoom,
					storageFirstChunkSize - 100, storageFirstChunkSize, storageChunkSize,
					storagePartSize - 1, storagePartSize, storagePartSize + 1, 3 * storagePartSize,
					storageFrameMaxData - 1, storageFrameMaxData, storageFrameMaxData + 1, 2 * storageFrameMaxData, 2*storageFrameMaxData + 7,
				} {
					checkCompressed(t, sc, s.compression, dataOf(size), max(size, 1))
				}
				for _, piece := range []int{1, 7, 4096, storageBlockSize} {
					checkCompressed(t, sc, s.compression, dataOf(150_000), piece)
				}
			})
		}
	}
}

// TestStorageCompression_FullChunk checks that data that ends exactly where a
// chunk is full opens: the chunk is the last, as the writer seals a chunk as
// not the last only once it has more data. Else the stream would end with an
// empty chunk, which no reader opens. Data that does not compress is stored,
// so that the test knows how much of it fits.
func TestStorageCompression_FullChunk(t *testing.T) {
	t.Parallel()

	info := &StorageInfo{Created: time.Unix(0, 1), Compression: CompressionTypeDeflate}
	const other = storageChunkSize - storageFrameHeaderSize - storagePartHeaderSize
	first := other - storageHeaderSize - storageInfoLengthSize - len(encodedStorageInfo(t, info))
	sc := newStorageCipher(t, CipherTypeAES256GCM)
	for size, chunks := range map[int]int64{
		first - 1: 1, first: 1, first + 1: 2,
		first + other - 1: 2, first + other: 2, first + other + 1: 3,
	} {
		data := randomData("full", size)
		sealed, err := sc.Seal(data, nil, info)
		if err != nil {
			t.Fatal(err)
		}
		if got, _, ok := storageLayout(int64(len(sealed))); !ok || got != chunks {
			t.Errorf("%d bytes sealed as %d chunks, want %d", size, got, chunks)
		}
		if opened, _, err := openStorageEvery(t, sc, sealed, nil); err != nil || !bytes.Equal(opened, data) {
			t.Errorf("%d bytes opened as %d, %v", size, len(opened), err)
		}
	}
}

// TestStorageCompression_Size checks that data that compresses takes less
// room, little more than its parts take on their own, as the writer fills the
// chunks, that data that does not grows by less than 0.1%, and that the chunks
// still fill their blocks, so that block i starts at i × 64 KiB: each opens as
// chunk i from there.
func TestStorageCompression_Size(t *testing.T) {
	t.Parallel()

	const size = 3 << 20
	sc := newStorageCipher(t, CipherTypeAES256GCM)
	for _, tc := range []struct {
		compression CompressionType
		kind        string
		limit       float64
	}{
		{CompressionTypeDeflate, "text", 0.21}, {CompressionTypeDeflate, "zeros", 0.045},
		{CompressionTypeDeflate, "mixed", 0.46}, {CompressionTypeDeflate, "random", 1.001},
		{CompressionTypeLZ4, "text", 0.40}, {CompressionTypeLZ4, "zeros", 0.045},
		{CompressionTypeLZ4, "mixed", 0.51}, {CompressionTypeLZ4, "random", 1.001},
		{CompressionTypeLZ4HC, "text", 0.245}, {CompressionTypeLZ4HC, "zeros", 0.045},
		{CompressionTypeLZ4HC, "mixed", 0.47}, {CompressionTypeLZ4HC, "random", 1.001},
	} {
		sealed := checkCompressed(t, sc, tc.compression, compressionData[tc.kind](size), size)
		if ratio := float64(len(sealed)) / size; ratio > tc.limit {
			t.Errorf("%s: %s sealed at %.4f of its size, want at most %.4f", tc.compression, tc.kind, ratio, tc.limit)
		}
		stream, err := sc.(*storageCipher).newStream(sealed[:storageHeaderSize], []byte("item-1"), false)
		if err != nil {
			t.Fatal(err)
		}
		for i := storageBlockSize; i < len(sealed); i += storageBlockSize {
			end := min(i+storageBlockSize, len(sealed))
			if _, err := stream.open(nil, sealed[i:end], uint64(i/storageBlockSize), end == len(sealed)); err != nil {
				t.Fatalf("%s: %s: block %d: %v", tc.compression, tc.kind, i/storageBlockSize, err)
			}
		}
	}
}

// TestStorageCompression_Auto checks what the writer decides if it may: it
// compresses data that shrinks by 5% or more, and leaves alone data that does
// not, or that is so small that the stream would grow, and the stream's
// metadata names what it did. The stream is the one that a writer seals which
// is asked for that compression, or for none.
func TestStorageCompression_Auto(t *testing.T) {
	t.Parallel()

	largeInfo := &StorageInfo{Path: strings.Repeat("p", storageMaxCompressedInfoSize-100)}
	start := randomData("start", 30_000)
	for name, tc := range map[string]struct {
		info *StorageInfo
		data []byte
		want bool
	}{
		"text":                    {data: textData(500_000), want: true},
		"small text":              {data: textData(1000), want: true},
		"tiny text":               {data: textData(20)},
		"empty":                   {},
		"random":                  {data: randomData("auto", 500_000)},
		"small random":            {data: randomData("auto", 100)},
		"zeros":                   {data: make([]byte, 5000), want: true},
		"first chunk exactly":     {data: textData(storageFirstChunkSize - 100), want: true},
		"random start, then text": {data: append(slices.Clone(start), textData(500_000)...), want: true},
		"text start, then random": {data: append(textData(70_000), randomData("rest", 500_000)...), want: true},
		"random chunk, then text": {data: append(randomData("chunk", 70_000), textData(500_000)...)},
		"text, large metadata":    {info: largeInfo, data: textData(500_000), want: true},
		"random, large metadata":  {info: largeInfo, data: randomData("auto", 500_000)},
	} {
		for auto, compression := range map[CompressionType]CompressionType{
			CompressionTypeAuto:      CompressionTypeDeflate,
			CompressionTypeAutoLZ4:   CompressionTypeLZ4,
			CompressionTypeAutoLZ4HC: CompressionTypeLZ4HC,
		} {
			t.Run(name+"/"+auto.String(), func(t *testing.T) {
				t.Parallel()

				sc := fixStorageCipher(newStorageCipher(t, CipherTypeAES256GCM))
				info := StorageInfo{Name: "a"}
				if tc.info != nil {
					info = *tc.info
				}
				sealed, err := sc.Seal(tc.data, nil, info.withCompression(auto))
				if err != nil {
					t.Fatal(err)
				}
				opened, got, err := openStorageEvery(t, sc, sealed, nil)
				if err != nil || !bytes.Equal(opened, tc.data) {
					t.Fatalf("opened %d bytes, %v", len(opened), err)
				}
				direct := compression
				if !tc.want {
					direct = ""
				}
				if got.Compression != direct.inStream() {
					t.Fatalf("compressed with %q, want %q", got.Compression, direct.inStream())
				}
				// A cipher with the same random bytes seals the same stream.
				again := fixStorageCipher(newStorageCipher(t, CipherTypeAES256GCM))
				want, err := again.Seal(tc.data, nil, got.withCompression(direct))
				if err != nil || !bytes.Equal(sealed, want) {
					t.Fatalf("sealed %d bytes, want the %d bytes that %q gives: %v", len(sealed), len(want), direct, err)
				}
			})
		}
	}
}

// TestStorageCompressor_Worthwhile checks the threshold of CompressionTypeAuto
// to the byte: compressing pays if the first part, the frame's header and what
// the metadata grows by together take 95% of the data or less.
func TestStorageCompressor_Worthwhile(t *testing.T) {
	t.Parallel()

	const size = 10_000
	c := newStorageCompressor(CompressionTypeAuto, nil, 0)
	c.data = append(c.data, textData(size)...)
	c.pack(size)
	most := size*95/100 - len(c.part) - storageFrameHeaderSize
	if c.infoGrowth = most; !c.worthwhile() {
		t.Error("does not compress data that shrinks by 5%")
	}
	if c.infoGrowth = most + 1; c.worthwhile() {
		t.Error("compresses data that shrinks by less than 5%")
	}
}

// dataWithRoom returns the data of two parts that leave room bytes, or a few
// more, of the first chunk of a stream with the metadata: random bytes that
// take most of the chunk, and zeros that take next to nothing.
func dataWithRoom(tb testing.TB, info *StorageInfo, room int) []byte {
	tb.Helper()

	data := make([]byte, 2*storagePartSize)
	first, second := data[:storagePartSize], data[storagePartSize:]
	copy(first, randomData("first", 40_000))
	copy(second, randomData("second", 30_000))
	c := newStorageCompressor(CompressionTypeDeflate, nil, 0)
	size := func(part []byte) int {
		c.data = append(c.data[:0], part...)
		c.pack(len(part))
		return len(c.part)
	}
	left := storageFirstChunkSize - storageInfoLengthSize - len(encodedStorageInfo(tb, info)) - storageFrameHeaderSize - size(first) - room
	for random := 30_000; random > 0; {
		excess := size(second) - left
		if excess <= 0 {
			return data
		}
		// Nearly every random byte less makes the part smaller by one.
		random = max(0, random-max(1, excess*3/4))
		clear(second[random:])
	}
	tb.Fatalf("no data leaves room for %d bytes", room)
	return nil
}

// TestStorageCompression_SmallRoom checks that the writer seals a stream that
// opens whatever room the parts in a chunk leave for the next, down to none,
// that it makes a shorter part for the room only if that is 256 bytes or more,
// and that it uses less room for a part that fits as a whole. A part that did
// not get smaller fills the room as it is, without compressing it again.
func TestStorageCompression_SmallRoom(t *testing.T) {
	t.Parallel()

	sc := newStorageCipher(t, CipherTypeAES256GCM)
	info := &StorageInfo{Created: time.Unix(0, 1), Compression: CompressionTypeDeflate}
	long, short := textData(3000), randomData("short", 10)
	// Its first bytes get smaller, but not all of it.
	stored := append(make([]byte, 60), randomData("stored", 3000)...)
	for _, wanted := range []int{0, 1, 2, 3, 4, 5, 8, 12, 13, 14, 20, 100, 200, 250, 252, 253, 254, 255, 256, 257, 260, 300} {
		start := dataWithRoom(t, info, wanted)
		for _, rest := range [][]byte{long, short, stored} {
			var sealed bytes.Buffer
			w, err := sc.NewWriter(&sealed, nil, info)
			if err == nil {
				_, err = w.Write(start)
			}
			if err != nil {
				t.Fatal(err)
			}
			sw := w.(*storageWriter)
			room := storageChunkCap(0) - len(sw.secrets.chunk)
			if sw.index > 0 || room < wanted || room > wanted+10 {
				t.Fatalf("the data leaves %d bytes of chunk %d, want %d", room, sw.index, wanted)
			}
			if _, err := w.Write(rest); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			opened, _, err := sc.Open(sealed.Bytes(), nil)
			if err != nil || !bytes.Equal(opened, append(slices.Clone(start), rest...)) {
				t.Fatalf("room for %d bytes: opened %d bytes, %v", room, len(opened), err)
			}
			ra, err := sc.NewReaderAt(bytes.NewReader(sealed.Bytes()), int64(sealed.Len()), nil)
			if err != nil {
				t.Fatal(err)
			}
			first, err := ra.(*storageReaderAt).openFrame(0, make([]byte, storageBlockSize), make([]byte, 0, storageChunkSize))
			if err != nil {
				t.Fatal(err)
			}
			// The short data makes a part of 14 bytes, the long one of hundreds.
			want := 2
			if room >= 256 || len(rest) == 10 && room >= 14 {
				want = 3
			}
			if len(first.parts) != want {
				t.Errorf("room for %d bytes, and %d bytes more: first chunk of %d parts, want %d", room, len(rest), len(first.parts), want)
			}
			if part := first.parts[len(first.parts)-1]; want == 3 && len(rest) == len(stored) && (!part.stored || part.size != room-storagePartHeaderSize) {
				t.Errorf("room for %d bytes: part of %d bytes, stored: %t; want one that is and fills the room", room, part.size, part.stored)
			}
		}
	}
}

// TestStorageCompression_FitTries checks that the writer stops looking for how
// much of a part fits into a chunk if every guess is too high, as the data
// compresses less at its start than on average, and then takes as much as fits
// for certain.
func TestStorageCompression_FitTries(t *testing.T) {
	t.Parallel()

	sc := newStorageCipher(t, CipherTypeAES256GCM)
	info := &StorageInfo{Created: time.Unix(0, 1), Compression: CompressionTypeDeflate}
	// Zeros with random bytes among them, which get rarer.
	thinning := make([]byte, storagePartSize)
	random := randomData("thinning", 2*storagePartSize)
	for i := range thinning {
		if float64(random[2*i]) < 200*math.Exp(-float64(i)/4000) {
			thinning[i] = random[2*i+1]
		}
	}
	for _, wanted := range []int{2000, 3000, 4000} {
		var sealed bytes.Buffer
		w, err := sc.NewWriter(&sealed, nil, info)
		if err != nil {
			t.Fatal(err)
		}
		start := dataWithRoom(t, info, wanted)
		if _, err := w.Write(start); err != nil {
			t.Fatal(err)
		}
		room := storageChunkCap(0) - len(w.(*storageWriter).secrets.chunk)
		if _, err = w.Write(thinning); err == nil {
			err = w.Close()
		}
		if err != nil {
			t.Fatal(err)
		}
		opened, _, err := openStorageEvery(t, sc, sealed.Bytes(), nil)
		if err != nil || !bytes.Equal(opened, append(start, thinning...)) {
			t.Fatalf("room for %d bytes: opened %d bytes, %v", room, len(opened), err)
		}
		ra, err := sc.NewReaderAt(bytes.NewReader(sealed.Bytes()), int64(sealed.Len()), nil)
		if err != nil {
			t.Fatal(err)
		}
		first, err := ra.(*storageReaderAt).openFrame(0, make([]byte, storageBlockSize), make([]byte, 0, storageChunkSize))
		if err != nil {
			t.Fatal(err)
		}
		if part := first.parts[len(first.parts)-1]; len(first.parts) != 3 || part.stored || part.size != room-storagePartHeaderSize {
			t.Errorf("room for %d bytes: %d parts, the last of %d bytes, stored: %t; want 3, and one compressed that is sure to fit", room, len(first.parts), part.size, part.stored)
		}
	}
}

// TestStorageCompressor_Limit checks that a part that flate compresses to
// exactly the size of its data, or more, is stored as it is: a reader rejects
// a compressed part that is not smaller. flate stores such data in blocks of its
// own, so the test writes the output itself.
func TestStorageCompressor_Limit(t *testing.T) {
	t.Parallel()

	const size = 100
	c := newStorageCompressor(CompressionTypeDeflate, nil, 0)
	for written, want := range map[int]error{size - 1: nil, size: errStoragePartLarger} {
		c.data = append(c.data[:0], randomData("limit", size)...)
		c.pack(size)
		c.part = c.part[:storagePartHeaderSize]
		if _, err := c.Write(make([]byte, written)); !errors.Is(err, want) {
			t.Errorf("wrote %d bytes for a part of %d: %v, want %v", written, size, err, want)
		}
	}
}

// TestStorageCompressor_LZ4Errors checks that a part whose LZ4 block fails or
// does not decompress to its data is stored as it is, so that an error of the
// compressor never loses data, and that the compressor gets no more room than
// a part that is smaller than its data may take.
func TestStorageCompressor_LZ4Errors(t *testing.T) {
	t.Parallel()

	data := textData(1000)
	valid := lz4Block(t, data)
	other := lz4Block(t, textData(999))
	flip := slices.Clone(valid)
	flip[5] ^= 1 // A literal.
	for name, tc := range map[string]struct {
		block  []byte
		err    error
		stored bool
	}{
		"valid":           {block: valid},
		"error":           {block: valid, err: errStorageFrame, stored: true},
		"nothing":         {stored: true},
		"other literal":   {block: flip, stored: true},
		"less data":       {block: other, stored: true},
		"more data":       {block: lz4Block(t, textData(1001)), stored: true},
		"invalid":         {block: valid[:len(valid)-1], stored: true},
		"no block at all": {block: bytes.Repeat([]byte{0xff}, 999), stored: true},
	} {
		c := newStorageCompressor(CompressionTypeLZ4, nil, 0)
		c.data = append(c.data, data...)
		c.lz4 = func(_, dst []byte) (int, error) {
			if len(dst) != len(data)-1 {
				t.Errorf("%s: room for %d bytes, want %d", name, len(dst), len(data)-1)
			}
			return copy(dst, tc.block), tc.err
		}
		want := storagePartOf(uint32(len(valid)), valid) //nolint:gosec // At most 1000.
		if tc.stored {
			want = storedPart(data)
		}
		if stored := c.pack(len(data)); stored != tc.stored || !bytes.Equal(c.part, want) {
			t.Errorf("%s: part of %d bytes, stored: %t; want %d, %t", name, len(c.part), stored, len(want), tc.stored)
		}
	}
}

// TestStorageCompression_LargeInfo checks the limit of the metadata of a
// compressed stream, 65 204 bytes, which is part of the format: up to there,
// its first chunk has room for data, and any data seals and opens; past it, a
// writer fails before it writes, and no opener accepts the stream. Else a
// stream could start with a frame without data, which no reader opens.
func TestStorageCompression_LargeInfo(t *testing.T) {
	t.Parallel()

	const limit = 65_204
	sc := newStorageCipher(t, CipherTypeAES256GCM)
	infoOf := func(compression CompressionType, size int) *StorageInfo {
		t.Helper()

		info := &StorageInfo{Created: time.Unix(0, 1), Path: strings.Repeat("p", 60_000), Compression: compression.inStream()}
		info.Path += strings.Repeat("p", size-len(encodedStorageInfo(t, info)))
		return info.withCompression(compression)
	}
	for _, ct := range allCompressionTypes {
		for _, data := range [][]byte{[]byte("hello"), textData(3000), randomData("room", 3000)} {
			for size := limit; size > limit-1000; size -= 41 {
				info := infoOf(ct, size)
				sealed, err := sc.Seal(data, nil, info)
				if err != nil {
					t.Fatalf("%s: Seal with metadata of %d bytes: %v", ct, size, err)
				}
				opened, got, err := openStorageEvery(t, sc, sealed, nil)
				if err != nil || !bytes.Equal(opened, data) || got.Path != info.Path {
					t.Fatalf("%s: metadata of %d bytes: opened %d bytes, %v", ct, size, len(opened), err)
				}
			}
		}
	}

	for _, ct := range allCompressionTypes {
		info := infoOf(ct, limit)
		info.Path += "p"
		if _, err := sc.Seal([]byte("hello"), nil, info); !errors.Is(err, errInvalidStorageInfo) {
			t.Errorf("%s: Seal with metadata of %d bytes: %v, want errInvalidStorageInfo", ct, limit+1, err)
		}
	}
	for _, ct := range streamCompressionTypes {
		info := infoOf(ct, limit)
		encoded, err := storageInfoEncMode.Marshal(&storageInfoWire{Created: unixNano(info.Created), Path: info.Path + "p", Compression: string(ct)})
		if err != nil || len(encoded) != limit+1 {
			t.Fatalf("encoded metadata to %d bytes, %v", len(encoded), err)
		}
		sealed := sealStorageChunks(t, sc, nil, compressedStorageChunks(encoded, storageFramePlaintext(0, 5, storedPart([]byte("hello"))))...)
		if _, _, err := openStorageEvery(t, sc, sealed, nil); !errors.Is(err, errStorageInfo) {
			t.Errorf("%s: metadata of %d bytes opened with %v, want errStorageInfo", ct, limit+1, err)
		}
	}
}

// countingReaderAt counts the calls of ReadAt, and fails them once err is set.
type countingReaderAt struct {
	r     io.ReaderAt
	calls int
	err   error
}

func (c *countingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	c.calls++
	if c.err != nil {
		return 0, c.err
	}
	return c.r.ReadAt(p, off)
}

// TestStorageCompression_ReadAt checks that ReadAt returns the data of any
// range of a compressed stream, and that it opens few chunks: reading on
// where the last call ended opens only the chunks that hold the range.
func TestStorageCompression_ReadAt(t *testing.T) {
	t.Parallel()

	for kind, dataOf := range compressionData {
		for _, compression := range streamCompressionTypes {
			t.Run(kind+"/"+compression.String(), func(t *testing.T) {
				t.Parallel()

				sc := newStorageCipher(t, CipherTypeAES256GCM)
				data := dataOf(4<<20 + 11)
				sealed, err := sc.Seal(data, nil, &StorageInfo{Compression: compression})
				if err != nil {
					t.Fatal(err)
				}
				source := &countingReaderAt{r: bytes.NewReader(sealed)}
				ra, err := sc.NewReaderAt(source, int64(len(sealed)), nil)
				if err != nil {
					t.Fatal(err)
				}
				if ra.Size() != int64(len(data)) {
					t.Fatalf("size %d, want %d", ra.Size(), len(data))
				}
				offsets := randomData("offsets", 200*8)
				for i := 0; i < len(offsets); i += 8 {
					off := int64(binary.BigEndian.Uint32(offsets[i:])) % ra.Size()
					size := int64(binary.BigEndian.Uint32(offsets[i+4:])) % 100_000
					got := make([]byte, size)
					n, err := ra.ReadAt(got, off)
					want := data[off:min(off+size, ra.Size())]
					if !bytes.Equal(got[:n], want) || (err != nil) != (int64(len(want)) < size) || err != nil && !errors.Is(err, io.EOF) {
						t.Fatalf("ReadAt of %d bytes at %d: %d bytes, %v", size, off, n, err)
					}
				}

				// A new reader seeks once, then reads on.
				ra, err = sc.NewReaderAt(source, int64(len(sealed)), nil)
				if err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, 1000)
				if _, err := ra.ReadAt(buf, ra.Size()/2); err != nil {
					t.Fatal(err)
				}
				for off := ra.Size()/2 + 1000; off < ra.Size()/2+400_000; off += 1000 {
					source.calls = 0
					if _, err := ra.ReadAt(buf, off); err != nil {
						t.Fatal(err)
					}
					// 1000 bytes lie in two chunks at most.
					if source.calls > 2 {
						t.Fatalf("reading on at %d opened %d chunks, want 2 at most", off, source.calls)
					}
				}
			})
		}
	}
}

// storagePartOf returns a part of a frame with the size and body as given.
func storagePartOf(size uint32, body []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, size), body...)
}

// storedPart returns a part that holds the data as it is.
func storedPart(data []byte) []byte {
	return storagePartOf(uint32(len(data))|1<<31, data) //nolint:gosec // At most storagePartSize.
}

// deflate returns the data compressed by the standard library's compress/flate,
// so that the tests check that crop reads the output of another DEFLATE too.
func deflate(tb testing.TB, data []byte) []byte {
	tb.Helper()

	var b bytes.Buffer
	w, err := flate.NewWriter(&b, flate.BestCompression)
	if err == nil {
		_, err = w.Write(data)
	}
	if err == nil {
		err = w.Close()
	}
	if err != nil {
		tb.Fatal(err)
	}
	return b.Bytes()
}

// lz4Block returns the data compressed to an LZ4 block, of any size.
func lz4Block(tb testing.TB, data []byte) []byte {
	tb.Helper()

	block := make([]byte, lz4.CompressBlockBound(len(data)))
	n, err := lz4.CompressBlock(data, block, nil)
	if err != nil {
		tb.Fatal(err)
	}
	return block[:n]
}

// compressedBody returns the data compressed as a stream that names the
// compression type holds it.
func compressedBody(tb testing.TB, compression CompressionType, data []byte) []byte {
	tb.Helper()

	if compression == CompressionTypeLZ4 {
		return lz4Block(tb, data)
	}
	return deflate(tb, data)
}

// compressedPart returns a part that holds the data compressed.
func compressedPart(tb testing.TB, compression CompressionType, data []byte) []byte {
	tb.Helper()

	body := compressedBody(tb, compression, data)
	return storagePartOf(uint32(len(body)), body) //nolint:gosec // At most storagePartSize.
}

// deflatedPart returns a part that holds the data compressed with DEFLATE.
func deflatedPart(tb testing.TB, data []byte) []byte {
	tb.Helper()

	return compressedPart(tb, CompressionTypeDeflate, data)
}

// storageFramePlaintext returns a frame with the offset, length and parts as
// given.
func storageFramePlaintext(offset uint64, length uint32, parts ...[]byte) []byte {
	b := binary.BigEndian.AppendUint64(nil, offset)
	b = binary.BigEndian.AppendUint32(b, length)
	return append(b, bytes.Join(parts, nil)...)
}

// compressedStorageChunks returns the plaintexts of the chunks of a compressed
// stream with the frames: the metadata before the first, and zero bytes after
// each but the last.
func compressedStorageChunks(encodedInfo []byte, frames ...[]byte) [][]byte {
	chunks := make([][]byte, len(frames))
	for i, frame := range frames {
		chunks[i] = frame
		if i == 0 {
			chunks[i] = storageFirstChunk(encodedInfo, frame)
		}
		if i < len(frames)-1 {
			chunks[i] = append(slices.Clone(chunks[i]), make([]byte, storageChunkCap(uint64(i))-len(chunks[i]))...)
		}
	}
	return chunks
}

// TestStorageCompression_InvalidFrames checks that every opener rejects a
// compressed stream that no writer seals, even when the stream's key sealed
// it, and that none decompresses past the length that a frame may have. The
// valid streams show that the rejections are not the fault of how the test
// makes them.
func TestStorageCompression_InvalidFrames(t *testing.T) {
	t.Parallel()

	info := encodedStorageInfo(t, &StorageInfo{Created: time.Unix(0, 1), Compression: CompressionTypeDeflate})
	frame, part := storageFramePlaintext, storagePartOf
	pad := func(b []byte, rest ...byte) []byte { return append(slices.Clone(b), rest...) }
	// 120 bytes each, compressed and as they are.
	hello, world := strings.Repeat("hello ", 20), strings.Repeat("world ", 20)
	helloBody := deflate(t, []byte(hello))
	helloSize := uint32(len(helloBody)) //nolint:gosec // A few bytes.
	helloPart, worldPart, storedHello := part(helloSize, helloBody), deflatedPart(t, []byte(world)), storedPart([]byte(hello))
	zeros := deflatedPart(t, make([]byte, storagePartSize))
	largest := slices.Repeat([][]byte{zeros}, 16)
	oneFrame := func(length uint32, parts ...[]byte) [][]byte { return [][]byte{frame(0, length, parts...)} }

	for name, tc := range map[string]struct {
		frames [][]byte
		want   string
	}{
		"valid, one chunk":   {frames: oneFrame(120, helloPart), want: hello},
		"valid, stored part": {frames: oneFrame(120, storedHello), want: hello},
		"valid, two parts":   {frames: oneFrame(storagePartSize+120, zeros, helloPart), want: string(make([]byte, storagePartSize)) + hello},
		"valid, most parts":  {frames: oneFrame(1_048_576, largest...), want: string(make([]byte, 1_048_576))},
		"valid, two chunks":  {frames: [][]byte{frame(0, 120, helloPart), frame(120, 120, worldPart)}, want: hello + world},
		"valid, three chunks": {
			frames: [][]byte{frame(0, 120, helloPart), frame(120, 120, worldPart), frame(240, 120, storedHello)},
			want:   hello + world + hello,
		},
		"no frame":     {frames: [][]byte{nil}},
		"short header": {frames: [][]byte{frame(0, 120)[:storageFrameHeaderSize-1]}},

		"more data than a frame may have": {frames: oneFrame(1_048_577, append(slices.Clone(largest), storedPart([]byte{0}))...)},
		"largest length field":            {frames: oneFrame(1<<32-1, helloPart)},
		"no part":                         {frames: oneFrame(120)},
		"short part header":               {frames: oneFrame(120, helloPart[:storagePartHeaderSize-1])},
		"part larger than the chunk":      {frames: oneFrame(120, part(helloSize+1, helloBody))},
		"largest part size":               {frames: oneFrame(120, part(1<<31-1, helloBody))},
		"part missing":                    {frames: oneFrame(storagePartSize+120, zeros)},
		"short part before another":       {frames: oneFrame(240, helloPart, worldPart)},
		"compressed part larger":          {frames: oneFrame(5, part(10, append([]byte{1, 5, 0, 0xfa, 0xff}, "hello"...)))},
		// The DEFLATE stream of the 19 bytes "crop storage vector", by zlib.
		"compressed part as large": {frames: oneFrame(19, part(19, mustHex(t, "4b2eca2f50282ec92f4a4c4f55284b4d06b200")))},
		"stored part shorter":      {frames: oneFrame(121, storedHello)},
		"stored part longer":       {frames: oneFrame(119, storedHello)},

		"empty DEFLATE stream":          {frames: oneFrame(120, part(0, nil))},
		"cut DEFLATE stream":            {frames: oneFrame(120, part(helloSize-1, helloBody[:helloSize-1]))},
		"corrupt DEFLATE stream":        {frames: oneFrame(120, part(3, []byte{0xff, 0xff, 0xff}))},
		"a byte after the DEFLATE":      {frames: oneFrame(120, part(helloSize+1, pad(helloBody, 0)))},
		"bytes after the DEFLATE":       {frames: oneFrame(120, part(helloSize+9, pad(helloBody, make([]byte, 9)...)))},
		"length shorter than the data":  {frames: oneFrame(119, helloPart)},
		"length longer than the data":   {frames: oneFrame(121, helloPart)},
		"part that holds more than its": {frames: oneFrame(storagePartSize, deflatedPart(t, make([]byte, 5_000_000)))},

		"padding in the last chunk":           {frames: oneFrame(120, helloPart, []byte{0})},
		"bytes after the last frame":          {frames: oneFrame(120, helloPart, []byte{1})},
		"padding not zero":                    {frames: [][]byte{frame(0, 120, helloPart, []byte{0, 1}), frame(120, 120, worldPart)}},
		"first offset not zero":               {frames: [][]byte{frame(1, 120, helloPart)}},
		"gap between offsets":                 {frames: [][]byte{frame(0, 120, helloPart), frame(121, 120, worldPart)}},
		"offsets overlap":                     {frames: [][]byte{frame(0, 120, helloPart), frame(119, 120, worldPart)}},
		"gap in the middle":                   {frames: [][]byte{frame(0, 120, helloPart), frame(121, 120, worldPart), frame(241, 120, helloPart)}},
		"overlap in the middle":               {frames: [][]byte{frame(0, 120, helloPart), frame(119, 120, worldPart), frame(239, 120, helloPart)}},
		"middle past the last":                {frames: [][]byte{frame(0, 120, helloPart), frame(120, 120, worldPart), frame(121, 120, helloPart)}},
		"last ends within the middle":         {frames: [][]byte{frame(0, 120, helloPart), frame(120, 120, worldPart), frame(121, 5, storedPart([]byte("hello")))}},
		"offset past what chunks before hold": {frames: [][]byte{frame(0, 120, helloPart), frame(storageFrameMaxData+1, 120, worldPart)}},
		"offset that overflows":               {frames: [][]byte{frame(0, 120, helloPart), frame(1<<63, 120, worldPart)}},
		"largest offset":                      {frames: [][]byte{frame(0, 120, helloPart), frame(1<<64-1, 120, worldPart)}},
		"empty frame before another":          {frames: [][]byte{frame(0, 0), frame(0, 120, helloPart)}},
		"empty frame after another":           {frames: [][]byte{frame(0, 120, helloPart), frame(120, 0)}},
		"empty frame in the middle":           {frames: [][]byte{frame(0, 120, helloPart), frame(120, 0), frame(120, 120, worldPart)}},
		"empty frame with a part":             {frames: oneFrame(0, helloPart)},
		"empty frame with an empty part":      {frames: oneFrame(0, storedPart(nil))},
		"empty frame with a byte after it":    {frames: oneFrame(0, []byte{0})},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			sc := newStorageCipher(t, CipherTypeAES256GCM)
			sealed := sealStorageChunks(t, sc, nil, compressedStorageChunks(info, tc.frames...)...)
			opened, _, err := openStorageEvery(t, sc, sealed, nil)
			switch {
			case tc.want != "" && (err != nil || string(opened) != tc.want):
				t.Fatalf("opened %d bytes, %v, want %d", len(opened), err, len(tc.want))
			case tc.want == "" && !errors.Is(err, errStorageFrame):
				t.Fatalf("opened %d bytes, %v, want errStorageFrame", len(opened), err)
			}
		})
	}

	// The metadata of a stream names an algorithm, spelled as crop does.
	for _, ct := range []CompressionType{CompressionTypeAuto, CompressionTypeLZ4HC, CompressionTypeAutoLZ4, CompressionTypeAutoLZ4HC, "deflate", "lz4", "zstd"} {
		wire := storageInfoWire{Created: unixNano(time.Unix(0, 1)), Compression: string(ct)}
		encoded, err := storageInfoEncMode.Marshal(&wire)
		if err != nil {
			t.Fatal(err)
		}
		sc := newStorageCipher(t, CipherTypeAES256GCM)
		sealed := sealStorageChunks(t, sc, nil, compressedStorageChunks(encoded, frame(0, 120, helloPart))...)
		if _, _, err := openStorageEvery(t, sc, sealed, nil); !errors.Is(err, errStorageInfo) {
			t.Errorf("compression %q: opened with %v, want errStorageInfo", ct, err)
		}
	}
}

// TestStorageCompression_InvalidLZ4 checks that every opener rejects a part
// that holds no LZ4 block of exactly the part's data: a match that starts
// before the data, or data past the end of the part, would else show or
// overwrite memory of the program.
func TestStorageCompression_InvalidLZ4(t *testing.T) {
	t.Parallel()

	info := encodedStorageInfo(t, &StorageInfo{Created: time.Unix(0, 1), Compression: CompressionTypeLZ4})
	// The blocks of 260 bytes of text, by the C library, and of 100 bytes: a
	// literal, matches of 94 with offset 1, and 5 literals.
	text, zeros := mustHex(t, storageLZ4Repeated), mustHex(t, "1f0001004b500000000000")
	for name, tc := range map[string]struct {
		length uint32
		body   []byte
		want   string
	}{
		"valid text":             {length: 260, body: text, want: strings.Repeat("crop storage ", 20)},
		"valid zeros":            {length: 100, body: zeros, want: string(make([]byte, 100))},
		"empty":                  {length: 260},
		"cut":                    {length: 260, body: text[:len(text)-1]},
		"cut to the match":       {length: 260, body: text[:len(text)-6]},
		"only a token":           {length: 260, body: text[:1]},
		"bytes after the block":  {length: 260, body: append(slices.Clone(text), 0, 0)},
		"shorter than the data":  {length: 259, body: text},
		"longer than the data":   {length: 261, body: text},
		"much more data":         {length: 1000, body: lz4Block(t, make([]byte, 5_000_000))[:900]},
		"offset 0":               {length: 100, body: mustHex(t, "1f0000004b500000000000")},
		"offset before the data": {length: 100, body: mustHex(t, "1f0002004b500000000000")},
		"largest offset":         {length: 100, body: mustHex(t, "1f00ffff4b500000000000")},
		"endless match length":   {length: 1000, body: append(mustHex(t, "1f000100"), bytes.Repeat([]byte{0xff}, 900)...)},
		"endless literal length": {length: 1000, body: bytes.Repeat([]byte{0xff}, 900)},
		"a DEFLATE stream":       {length: 260, body: mustHex(t, storageDeflateRepeated)},
	} {
		sc := newStorageCipher(t, CipherTypeAES256GCM)
		frame := storageFramePlaintext(0, tc.length, storagePartOf(uint32(len(tc.body)), tc.body)) //nolint:gosec // At most 1000.
		opened, _, err := openStorageEvery(t, sc, sealStorageChunks(t, sc, nil, compressedStorageChunks(info, frame)...), nil)
		if tc.want != "" && (err != nil || string(opened) != tc.want) || tc.want == "" && !errors.Is(err, errStorageFrame) {
			t.Errorf("%s: opened %d bytes, %v, want %d", name, len(opened), err, len(tc.want))
		}
	}
}

// TestStorageCompression_InvalidEnds checks that NewReaderAt itself rejects a
// compressed stream whose first and last chunk contradict each other, or claim
// more data than the chunks can hold, as Size returns what they claim, and
// Open makes room for it. Three chunks leave the middle one unread.
func TestStorageCompression_InvalidEnds(t *testing.T) {
	t.Parallel()

	info := encodedStorageInfo(t, &StorageInfo{Created: time.Unix(0, 1), Compression: CompressionTypeDeflate})
	sc := newStorageCipher(t, CipherTypeAES256GCM)
	hello := storedPart([]byte("hello"))
	for name, tc := range map[string]struct {
		chunks int
		first  uint64
		last   uint64
		valid  bool
	}{
		"valid, two chunks":                 {chunks: 2, last: 5, valid: true},
		"valid, three chunks":               {chunks: 3, last: 6, valid: true},
		"as much as the chunks hold":        {chunks: 3, last: 5 + storageFrameMaxData, valid: true},
		"first does not start the data":     {chunks: 3, first: 1, last: 7},
		"gap":                               {chunks: 2, last: 6},
		"overlap":                           {chunks: 2, last: 4},
		"no data left for the middle":       {chunks: 3, last: 5},
		"last before the first ends":        {chunks: 3, last: 3},
		"more than the chunks hold":         {chunks: 3, last: 2*storageFrameMaxData + 1},
		"end that overflows":                {chunks: 3, last: 1<<63 - 3},
		"offset that overflows":             {chunks: 3, last: 1 << 63},
		"offset that overflows to negative": {chunks: 3, last: 1<<64 - 5},
	} {
		frames := [][]byte{storageFramePlaintext(tc.first, 5, hello), storageFramePlaintext(5, 1, storedPart([]byte{0})), storageFramePlaintext(tc.last, 5, hello)}
		if tc.chunks == 2 {
			frames = slices.Delete(frames, 1, 2)
		}
		sealed := sealStorageChunks(t, sc, nil, compressedStorageChunks(info, frames...)...)
		ra, err := sc.NewReaderAt(bytes.NewReader(sealed), int64(len(sealed)), nil)
		switch {
		case tc.valid && (err != nil || ra.Size() != int64(tc.last)+5): //nolint:gosec // At most 2 MiB.
			t.Errorf("%s: NewReaderAt: %v", name, err)
		case !tc.valid && !errors.Is(err, errStorageFrame):
			t.Errorf("%s: NewReaderAt: %v, want errStorageFrame", name, err)
		}
	}
}

// TestStorageCompression_ReadAtInvalid checks that ReadAt rejects a part that
// does not decompress, whichever of its data it is asked for, returns the data
// before that part, and reads the parts around it, as it opens no others.
func TestStorageCompression_ReadAtInvalid(t *testing.T) {
	t.Parallel()

	info := encodedStorageInfo(t, &StorageInfo{Created: time.Unix(0, 1), Compression: CompressionTypeDeflate})
	sc := newStorageCipher(t, CipherTypeAES256GCM)
	data := textData(2*storagePartSize + 1000)
	good, body := deflatedPart(t, data[:storagePartSize]), deflate(t, data[storagePartSize:2*storagePartSize])
	for name, bad := range map[string][]byte{
		"cut":      body[:len(body)-1],
		"trailer":  append(slices.Clone(body), 0),
		"too much": deflate(t, append(slices.Clone(data[storagePartSize:2*storagePartSize]), 0)),
	} {
		frame := storageFramePlaintext(0, uint32(len(data)), good, //nolint:gosec // 132 KB.
			storagePartOf(uint32(len(bad)), bad), deflatedPart(t, data[2*storagePartSize:])) //nolint:gosec // At most 64 KiB.
		sealed := sealStorageChunks(t, sc, nil, compressedStorageChunks(info, frame)...)
		ra, err := sc.NewReaderAt(bytes.NewReader(sealed), int64(len(sealed)), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			off, size, want int
			err             error
		}{
			{off: 0, size: storagePartSize, want: storagePartSize},
			{off: 2 * storagePartSize, size: 1000, want: 1000},
			{off: storagePartSize - 10, size: 100, want: 10, err: errStorageFrame},
			{off: storagePartSize, size: 1, err: errStorageFrame},
			{off: 2*storagePartSize - 1, size: 1, err: errStorageFrame},
			{off: 0, size: len(data), want: storagePartSize, err: errStorageFrame},
		} {
			got := make([]byte, tc.size)
			n, err := ra.ReadAt(got, int64(tc.off))
			if n != tc.want || !errors.Is(err, tc.err) || !bytes.Equal(got[:n], data[tc.off:tc.off+n]) {
				t.Errorf("%s: ReadAt of %d bytes at %d: %d bytes, %v, want %d, %v", name, tc.size, tc.off, n, err, tc.want, tc.err)
			}
		}
	}
}

// TestStorageCompression_InvalidMiddle checks that ReadAt rejects a chunk that
// contradicts where the first and the last chunk's data lie, which NewReaderAt
// checked, also if the range that it reads lies within that chunk alone: the
// data of the stream would otherwise depend on the ranges that were read.
func TestStorageCompression_InvalidMiddle(t *testing.T) {
	t.Parallel()

	info := encodedStorageInfo(t, &StorageInfo{Created: time.Unix(0, 1), Compression: CompressionTypeDeflate})
	sc := newStorageCipher(t, CipherTypeAES256GCM)
	type span struct{ offset, length int }
	for name, tc := range map[string]struct {
		spans []span
		pos   int64
		want  error
	}{
		"valid":                    {spans: []span{{0, 10}, {10, 90}, {100, 10}}, pos: 20},
		"gap after the first":      {spans: []span{{0, 10}, {11, 89}, {100, 10}}, pos: 20, want: errStorageFrame},
		"overlaps the first":       {spans: []span{{0, 10}, {9, 91}, {100, 10}}, pos: 20, want: errStorageFrame},
		"gap before the last":      {spans: []span{{0, 10}, {10, 89}, {100, 10}}, pos: 20, want: errStorageFrame},
		"overlaps the last":        {spans: []span{{0, 10}, {10, 91}, {100, 10}}, pos: 20, want: errStorageFrame},
		"runs into a later chunk":  {spans: []span{{0, 10}, {10, 100}, {50, 50}, {100, 10}}, pos: 12, want: errStorageFrame},
		"no data for a later one":  {spans: []span{{0, 10}, {10, 90}, {50, 50}, {100, 10}}, pos: 12, want: errStorageFrame},
		"no data for an early one": {spans: []span{{0, 10}, {10, 50}, {10, 90}, {100, 10}}, pos: 90, want: errStorageFrame},
	} {
		frames := make([][]byte, 0, len(tc.spans))
		for _, s := range tc.spans {
			frames = append(frames, storageFramePlaintext(uint64(s.offset), uint32(s.length), storedPart(make([]byte, s.length)))) //nolint:gosec // Small.
		}
		sealed := sealStorageChunks(t, sc, nil, compressedStorageChunks(info, frames...)...)
		ra, err := sc.NewReaderAt(bytes.NewReader(sealed), int64(len(sealed)), nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if n, err := ra.ReadAt(make([]byte, 5), tc.pos); !errors.Is(err, tc.want) || (err == nil) != (n == 5) {
			t.Errorf("%s: ReadAt(%d): %d bytes, %v, want %v", name, tc.pos, n, err, tc.want)
		}
	}
}

// TestStorageCompression_ReadInvalid checks that a reader that comes across a
// frame or a part that no writer seals returns nothing more, whatever the
// caller asks for next, and clears the plaintext it holds. Else a caller that
// reads on would get a stream that ends well but lacks a chunk.
func TestStorageCompression_ReadInvalid(t *testing.T) {
	t.Parallel()

	info := encodedStorageInfo(t, &StorageInfo{Created: time.Unix(0, 1), Compression: CompressionTypeDeflate})
	sc := newStorageCipher(t, CipherTypeAES256GCM)
	hello := []byte(strings.Repeat("hello ", 20))
	for name, bad := range map[string][]byte{
		"frame": storageFramePlaintext(119, 120, deflatedPart(t, hello)),
		"part":  storageFramePlaintext(120, 120, deflatedPart(t, hello[1:])),
	} {
		sealed := sealStorageChunks(t, sc, nil, compressedStorageChunks(info,
			storageFramePlaintext(0, 120, deflatedPart(t, hello)), bad, storageFramePlaintext(240, 120, deflatedPart(t, hello)))...)
		r, err := sc.NewReader(bytes.NewReader(sealed), nil)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(r); !bytes.Equal(got, hello) || !errors.Is(err, errStorageFrame) {
			t.Fatalf("bad %s: read %d bytes, %v, want the first chunk and errStorageFrame", name, len(got), err)
		}
		if !storageReaderCleared(r.(*storageReader)) {
			t.Errorf("bad %s: reader keeps plaintext after the error", name)
		}
		for range 3 {
			if n, err := r.Read(make([]byte, 1000)); n != 0 || !errors.Is(err, errStorageFrame) {
				t.Errorf("bad %s: read %d bytes after the error, %v, want errStorageFrame", name, n, err)
			}
		}
	}
}

// TestStorageDecompressor checks that a decompressor opens one part after the
// other, also after one that fails, and never writes past the size of a part,
// whatever it holds.
func TestStorageDecompressor(t *testing.T) {
	t.Parallel()

	type step struct {
		data  []byte
		size  int
		valid bool
	}
	steps := []step{
		{data: textData(1000), size: 1000, valid: true},
		{data: make([]byte, storagePartSize), size: storagePartSize, valid: true},
		{data: bytes.Repeat([]byte{0xff}, 100_000), size: 10},
		{data: textData(1000), size: 1001},
		{data: textData(1000), size: 1000, valid: true},
	}
	for _, ct := range streamCompressionTypes {
		d := storageDecompressor{compression: ct}
		buf := make([]byte, storagePartSize)
		for _, tc := range steps {
			clear(buf)
			got, err := d.open(storagePart{body: compressedBody(t, ct, tc.data), size: tc.size}, buf)
			if tc.valid && (err != nil || !bytes.Equal(got, tc.data)) || !tc.valid && !errors.Is(err, errStorageFrame) {
				t.Errorf("%s: opened a part of %d bytes that holds %d to %d, %v", ct, tc.size, len(tc.data), len(got), err)
			}
			if !allZero(buf[min(tc.size, len(buf)):]) {
				t.Errorf("%s: wrote past the %d bytes of a part", ct, tc.size)
			}
		}
	}
}

// TestStorageCompression_UnevenChunks checks that ReadAt opens few chunks also
// if the chunks hold so uneven amounts of data that every guess is wrong: 200
// chunks of one byte, one of 1 MiB, and another small one, as the reader knows
// where the last one starts. Else whoever has the key could make a stream that
// makes each ReadAt open every chunk.
func TestStorageCompression_UnevenChunks(t *testing.T) {
	t.Parallel()

	const small = 200
	frames := make([][]byte, 0, small+1)
	for i := range small {
		frames = append(frames, storageFramePlaintext(uint64(i), 1, storedPart([]byte{byte(i)})))
	}
	zeros := slices.Repeat([][]byte{deflatedPart(t, make([]byte, storagePartSize))}, storageFrameMaxData/storagePartSize)
	frames = append(frames,
		storageFramePlaintext(small, storageFrameMaxData, zeros...),
		storageFramePlaintext(small+storageFrameMaxData, 1, storedPart([]byte{0})),
	)

	info := encodedStorageInfo(t, &StorageInfo{Created: time.Unix(0, 1), Compression: CompressionTypeDeflate})
	sc := newStorageCipher(t, CipherTypeAES256GCM)
	sealed := sealStorageChunks(t, sc, nil, compressedStorageChunks(info, frames...)...)
	for _, pos := range []int64{0, 1, 77, 150, small - 1, small, small + storageFrameMaxData} {
		source := &countingReaderAt{r: bytes.NewReader(sealed)}
		ra, err := sc.NewReaderAt(source, int64(len(sealed)), nil)
		if err != nil {
			t.Fatal(err)
		}
		source.calls = 0
		var got [1]byte
		if _, err := ra.ReadAt(got[:], pos); err != nil {
			t.Fatalf("ReadAt(%d): %v", pos, err)
		}
		want := byte(0)
		if pos < small {
			want = byte(pos & 0xff)
		}
		if got[0] != want {
			t.Errorf("ReadAt(%d) returned %d, want %d", pos, got[0], want)
		}
		// 16 guesses, and the halvings of 202 chunks.
		if source.calls > 24 {
			t.Errorf("ReadAt(%d) opened %d of %d chunks, want 24 at most", pos, source.calls, len(frames))
		}
	}
}

// TestStorageOffsets checks that a storageOffsets keeps no more boundaries
// than its bound, that it still finds the ones around any position, and that
// it ignores a boundary that contradicts the others.
func TestStorageOffsets(t *testing.T) {
	t.Parallel()

	// Chunk i starts at 10 × i.
	const chunks = 3 * storageMaxBoundaries
	frameOf := func(chunk int64) storageFrame { return storageFrame{offset: chunk * 10, length: 10} }
	o, err := newStorageOffsets(chunks, frameOf(0), frameOf(chunks-1))
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range []storageBoundary{{5, 10}, {5, 9}, {5, chunks * 10}, {5, chunks*10 - 10}, {1, 11}} {
		o.add(b)
	}
	if len(o.known) != 4 {
		t.Fatalf("remembers contradicting boundaries: %v", o.known)
	}
	for chunk := range int64(chunks) {
		// Not in the order of the stream.
		b := storageBoundary{chunk * 7919 % chunks, chunk * 7919 % chunks * 10}
		o.add(b)
		if len(o.known) > storageMaxBoundaries {
			t.Fatalf("remembers %d boundaries, want %d at most", len(o.known), storageMaxBoundaries)
		}
		if from, to := o.around(b.offset + 5); from != b || to.chunk <= from.chunk || to.offset != to.chunk*10 {
			t.Fatalf("around %d: %v and %v", b.offset+5, from, to)
		}
	}
	if first, last := o.known[0], o.known[len(o.known)-1]; first != (storageBoundary{0, 0}) || last != (storageBoundary{chunks, chunks * 10}) {
		t.Errorf("forgot an end of the stream: %v, %v", first, last)
	}
}

// storageWriterCleared returns whether the writer dropped the compressor that
// it had, and neither holds plaintext.
func storageWriterCleared(sw *storageWriter, c *storageCompressor) bool {
	return sw.compressor == nil && allZero(sw.secrets.chunk[:cap(sw.secrets.chunk)]) &&
		storageCompressorCleared(c)
}

// storageCompressorCleared returns whether the compressor holds nothing that
// tells of its data, but for what flate holds.
func storageCompressorCleared(c *storageCompressor) bool {
	return allZero(c.data[:cap(c.data)]) && allZero(c.part[:cap(c.part)]) && allZero(c.check) &&
		(c.lz4Fast == nil || reflect.ValueOf(*c.lz4Fast).IsZero()) &&
		(c.lz4HC == nil || reflect.ValueOf(*c.lz4HC).IsZero())
}

// storageReaderCleared returns whether the reader of a compressed stream holds
// no plaintext, but for the window of flate, which it dropped.
func storageReaderCleared(sr *storageReader) bool {
	return allZero(sr.secrets.plaintext[:cap(sr.secrets.plaintext)]) && allZero(sr.secrets.part) &&
		sr.secrets.unread == nil && sr.secrets.parts == nil && sr.secrets.decompressor.r == nil
}

// TestStorageCompression_Burn checks that the writers and readers of
// compressed streams fail with ErrBurned after Burn, also in the middle of a
// chunk, and drop what holds their plaintext.
func TestStorageCompression_Burn(t *testing.T) {
	t.Parallel()

	data := textData(1_000_000)
	for _, compression := range allCompressionTypes {
		sc := newStorageCipher(t, CipherTypeAES256GCM)
		sealed, err := sc.Seal(data, nil, &StorageInfo{Compression: compression})
		if err != nil {
			t.Fatal(err)
		}
		writers := make([]*storageWriter, 0, 3)
		compressors := make([]*storageCompressor, 0, 3)
		for _, written := range []int{0, 1000, 500_000} {
			w, err := sc.NewWriter(io.Discard, nil, &StorageInfo{Compression: compression})
			if err == nil {
				_, err = w.Write(data[:written])
			}
			if err != nil {
				t.Fatal(err)
			}
			writers = append(writers, w.(*storageWriter))
			compressors = append(compressors, w.(*storageWriter).compressor)
		}
		r, err := sc.NewReader(bytes.NewReader(sealed), nil)
		if err == nil {
			_, err = r.Read(make([]byte, 10))
		}
		if err != nil {
			t.Fatal(err)
		}
		ra, err := sc.NewReaderAt(bytes.NewReader(sealed), int64(len(sealed)), nil)
		if err != nil {
			t.Fatal(err)
		}

		sc.Burn()
		for i, sw := range writers {
			if i%2 == 0 {
				if _, err := sw.Write([]byte("more")); !errors.Is(err, ErrBurned) {
					t.Errorf("%s: Write after Burn: %v, want ErrBurned", compression, err)
				}
			}
			if err := sw.Close(); !errors.Is(err, ErrBurned) {
				t.Errorf("%s: Close after Burn: %v, want ErrBurned", compression, err)
			}
			if !storageWriterCleared(sw, compressors[i]) {
				t.Errorf("%s: writer keeps plaintext after Burn", compression)
			}
		}
		if _, err := r.Read(make([]byte, 10)); !errors.Is(err, ErrBurned) {
			t.Errorf("%s: Read after Burn: %v, want ErrBurned", compression, err)
		}
		if !storageReaderCleared(r.(*storageReader)) {
			t.Errorf("%s: reader keeps plaintext after Burn", compression)
		}
		if _, err := ra.ReadAt(make([]byte, 10), 0); !errors.Is(err, ErrBurned) {
			t.Errorf("%s: ReadAt after Burn: %v, want ErrBurned", compression, err)
		}
	}
}

// TestStorageCompression_Clears checks that a writer drops the plaintext of a
// compressed stream once it is closed, and a reader once it returned io.EOF.
func TestStorageCompression_Clears(t *testing.T) {
	t.Parallel()

	for _, ct := range allCompressionTypes {
		sc := newStorageCipher(t, CipherTypeAES256GCM)
		var buf bytes.Buffer
		w, err := sc.NewWriter(&buf, nil, &StorageInfo{Compression: ct})
		if err != nil {
			t.Fatal(err)
		}
		compressor := w.(*storageWriter).compressor
		if _, err = w.Write(textData(200_000)); err == nil {
			err = w.Close()
		}
		if err != nil {
			t.Fatal(err)
		}
		if !storageWriterCleared(w.(*storageWriter), compressor) {
			t.Errorf("%s: writer keeps plaintext after Close", ct)
		}
		r, err := sc.NewReader(&buf, nil)
		if err == nil {
			_, err = io.Copy(io.Discard, r)
		}
		if err != nil {
			t.Fatal(err)
		}
		if !storageReaderCleared(r.(*storageReader)) {
			t.Errorf("%s: reader keeps plaintext after io.EOF", ct)
		}
		if n, err := r.Read(make([]byte, 1)); n != 0 || err != io.EOF { //nolint:errorlint // Read returns io.EOF itself.
			t.Errorf("Read after io.EOF: %d, %v", n, err)
		}
	}
}

// TestStorageCompression_AutoClears checks that a writer that decides against
// compression clears the data that it judged by.
func TestStorageCompression_AutoClears(t *testing.T) {
	t.Parallel()

	for _, ct := range allCompressionTypes {
		if !ct.isAuto() {
			continue
		}
		w, err := newStorageCipher(t, CipherTypeAES256GCM).NewWriter(io.Discard, nil, &StorageInfo{Compression: ct})
		if err != nil {
			t.Fatal(err)
		}
		sw := w.(*storageWriter)
		c := sw.compressor
		if _, err := w.Write(randomData("clears", storagePartSize)); err != nil {
			t.Fatal(err)
		}
		if sw.compressor != nil || !storageCompressorCleared(c) {
			t.Errorf("%s: writer keeps the data it judged by", ct)
		}
	}
}

// TestStorageCompression_OpenClears checks that Open, NewReader and NewReaderAt
// clear the plaintext that no caller ever gets, when they return the data or a
// reader and when they reject the stream after they opened its first chunk.
func TestStorageCompression_OpenClears(t *testing.T) {
	t.Parallel()

	for _, ct := range streamCompressionTypes {
		sc := newStorageCipher(t, CipherTypeAES256GCM)
		info := encodedStorageInfo(t, &StorageInfo{Created: time.Unix(0, 1), Compression: ct})
		hello := storedPart([]byte("hello"))
		full, broken := compressedPart(t, ct, textData(storagePartSize)), storagePartOf(2, []byte{0xff, 0xff})
		for name, tc := range map[string]struct {
			info   []byte
			frames [][]byte
			// start is the error of NewReader, all the one of Open after that, and
			// at the one of NewReaderAt.
			start, all, at error
		}{
			"valid":              {info: info, frames: [][]byte{storageFramePlaintext(0, 5, hello), storageFramePlaintext(5, 5, hello)}},
			"invalid metadata":   {info: []byte{0xff}, frames: [][]byte{storageFramePlaintext(0, 5, hello)}, start: errStorageInfo, at: errStorageInfo},
			"invalid frame":      {info: info, frames: [][]byte{storageFramePlaintext(1, 5, hello)}, start: errStorageFrame, at: errStorageFrame},
			"invalid last frame": {info: info, frames: [][]byte{storageFramePlaintext(0, 5, hello), storageFramePlaintext(4, 5, hello)}, all: errStorageFrame, at: errStorageFrame},
			"more data than the last frame says": {
				info:   info,
				frames: [][]byte{storageFramePlaintext(0, 5, hello), storageFramePlaintext(5, 5, hello), storageFramePlaintext(6, 1, storedPart([]byte("h")))},
				all:    errStorageFrame,
			},
			"invalid part": {info: info, frames: [][]byte{storageFramePlaintext(0, storagePartSize+5, full, broken)}, all: errStorageFrame},
		} {
			sealed := sealStorageChunks(t, sc, nil, compressedStorageChunks(tc.info, tc.frames...)...)
			stream, err := sc.(*storageCipher).newStream(sealed[:storageHeaderSize], nil, false)
			if err != nil {
				t.Fatal(err)
			}
			aead := stream.aead
			opened := &recordingAEAD{AEAD: aead}
			stream.aead = opened
			sr := &storageReader{
				r:       bytes.NewReader(sealed[storageHeaderSize:]),
				cipher:  sc.(*storageCipher),
				stream:  stream,
				sealed:  make([]byte, storageBlockSize+1),
				secrets: &storageReaderSecrets{plaintext: make([]byte, 0, storageChunkSize)},
			}
			if err := sr.start(); !errors.Is(err, tc.start) {
				t.Fatalf("%s: start: %v, want %v", name, err, tc.start)
			}
			if tc.start == nil {
				data, err := sr.readAll(sealed, nil)
				if !errors.Is(err, tc.all) {
					t.Fatalf("%s: readAll: %v, want %v", name, err, tc.all)
				}
				if err != nil && !allZero(data[:cap(data)]) {
					t.Errorf("%s: Open keeps the data that it opened", name)
				}
			}
			if !storageReaderCleared(sr) || !opened.cleared(t) {
				t.Errorf("%s: the reader keeps plaintext", name)
			}

			chunks, plaintextSize, _ := storageLayout(int64(len(sealed)))
			opened = &recordingAEAD{AEAD: aead}
			stream.aead = opened
			ra := &storageReaderAt{r: bytes.NewReader(sealed), stream: stream, size: int64(len(sealed)), chunks: chunks}
			if err := ra.start(plaintextSize); !errors.Is(err, tc.at) {
				t.Fatalf("%s: ReaderAt: %v, want %v", name, err, tc.at)
			}
			if !opened.cleared(t) {
				t.Errorf("%s: NewReaderAt keeps plaintext", name)
			}
		}
	}
}

// TestSplitStorageFrame_Offset checks that a frame whose offset the chunks
// before it cannot hold is refused by itself, before anything calculates with
// the offset: each of them holds 1 byte up to storageFrameMaxData.
func TestSplitStorageFrame_Offset(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		offset uint64
		want   error
	}{
		{offset: 4, want: errStorageFrame},
		{offset: 5},
		{offset: 5 * storageFrameMaxData},
		{offset: 5*storageFrameMaxData + 1, want: errStorageFrame},
		{offset: math.MaxUint64, want: errStorageFrame},
	} {
		plaintext := storageFramePlaintext(tc.offset, 5, storedPart([]byte("hello")))
		if _, err := splitStorageFrame(plaintext, 5, true); !errors.Is(err, tc.want) {
			t.Errorf("chunk 5 with offset %d: %v, want %v", tc.offset, err, tc.want)
		}
	}
}

// TestStorageCompression_Refuse checks that the readers name the compression of
// a stream before they decompress any of its data, so that a program can refuse
// a type whose decompressor it does not want to run: a stream whose first part
// does not decompress fails only once it is read.
func TestStorageCompression_Refuse(t *testing.T) {
	t.Parallel()

	for _, ct := range streamCompressionTypes {
		sc := newStorageCipher(t, CipherTypeAES256GCM)
		info := encodedStorageInfo(t, &StorageInfo{Created: time.Unix(0, 1), Compression: ct})
		broken := storageFramePlaintext(0, 5, storagePartOf(2, []byte{0xff, 0xff}))
		sealed := sealStorageChunks(t, sc, nil, compressedStorageChunks(info, broken)...)

		sr, err := sc.NewReader(bytes.NewReader(sealed), nil)
		if err != nil {
			t.Fatalf("%s: NewReader: %v", ct, err)
		}
		ra, err := sc.NewReaderAt(bytes.NewReader(sealed), int64(len(sealed)), nil)
		if err != nil {
			t.Fatalf("%s: NewReaderAt: %v", ct, err)
		}
		if got := sr.Info().Compression; got != ct {
			t.Errorf("reader names %q, want %q", got, ct)
		}
		if got := ra.Info().Compression; got != ct {
			t.Errorf("ReaderAt names %q, want %q", got, ct)
		}
		if _, err := sr.Read(make([]byte, 5)); !errors.Is(err, errStorageFrame) {
			t.Errorf("%s: Read: %v, want %v", ct, err, errStorageFrame)
		}
		if _, err := ra.ReadAt(make([]byte, 5), 0); !errors.Is(err, errStorageFrame) {
			t.Errorf("%s: ReadAt: %v, want %v", ct, err, errStorageFrame)
		}
	}
}

// TestStorageCompression_ReadAtClears checks that ReadAt of a compressed stream
// clears the buffers that it opened and decompressed chunks in, when it returns
// the data and when a part turns out to be invalid.
func TestStorageCompression_ReadAtClears(t *testing.T) {
	t.Parallel()

	for _, ct := range streamCompressionTypes {
		sc := newStorageCipher(t, CipherTypeAES256GCM)
		info := encodedStorageInfo(t, &StorageInfo{Created: time.Unix(0, 1), Compression: ct})
		full, broken := compressedPart(t, ct, textData(storagePartSize)), storagePartOf(2, []byte{0xff, 0xff})
		for name, tc := range map[string]struct {
			frame []byte
			size  int
			want  error
		}{
			"valid":        {frame: storageFramePlaintext(0, storagePartSize, full), size: storagePartSize},
			"invalid part": {frame: storageFramePlaintext(0, storagePartSize+5, full, broken), size: storagePartSize + 5, want: errStorageFrame},
		} {
			sealed := sealStorageChunks(t, sc, nil, compressedStorageChunks(info, tc.frame)...)
			source := &recordingReaderAt{r: bytes.NewReader(sealed)}
			ra, err := sc.NewReaderAt(source, int64(len(sealed)), nil)
			if err != nil {
				t.Fatal(err)
			}
			stream := ra.(*storageReaderAt).stream
			opened := &recordingAEAD{AEAD: stream.aead}
			stream.aead, source.bufs = opened, nil
			if _, err := ra.ReadAt(make([]byte, tc.size), 0); !errors.Is(err, tc.want) {
				t.Fatalf("%s: ReadAt: %v, want %v", name, err, tc.want)
			}
			if !opened.cleared(t) {
				t.Errorf("%s: ReadAt keeps the plaintext of a chunk", name)
			}
			if len(source.bufs) == 0 {
				t.Fatalf("%s: ReadAt read nothing", name)
			}
			for _, buf := range source.bufs {
				if !allZero(buf[:cap(buf)]) {
					t.Errorf("%s: ReadAt keeps decompressed data", name)
				}
			}
		}
	}
}

// recordingAEAD remembers the plaintexts that it opens, in the buffers of its
// caller.
type recordingAEAD struct {
	cipher.AEAD

	opened [][]byte
}

func (a *recordingAEAD) Open(dst, nonce, sealed, ad []byte) ([]byte, error) {
	plaintext, err := a.AEAD.Open(dst, nonce, sealed, ad)
	if err == nil && !allZero(plaintext) {
		a.opened = append(a.opened, plaintext)
	}
	return plaintext, err
}

// cleared returns whether the plaintexts are cleared, of which there must be
// one at least.
func (a *recordingAEAD) cleared(tb testing.TB) bool {
	tb.Helper()

	if len(a.opened) == 0 {
		tb.Fatal("opened no chunk")
	}
	return !slices.ContainsFunc(a.opened, func(plaintext []byte) bool { return !allZero(plaintext) })
}

// recordingReaderAt remembers the buffers that it reads into.
type recordingReaderAt struct {
	r    io.ReaderAt
	bufs [][]byte
}

func (r *recordingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	r.bufs = append(r.bufs, p)
	return r.r.ReadAt(p, off)
}

// TestStorageCompression_WriteErrors checks that a failure ends the writer of
// a compressed stream with its error, in every later call too, and clears the
// plaintext it holds.
func TestStorageCompression_WriteErrors(t *testing.T) {
	t.Parallel()

	sc := newStorageCipher(t, CipherTypeAES256GCM)
	check := func(w io.WriteCloser, data []byte, want error) {
		t.Helper()

		compressor := w.(*storageWriter).compressor
		_, err := w.Write(data)
		if err == nil {
			err = w.Close()
		}
		if !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
		if _, err := w.Write(data[:1]); !errors.Is(err, want) {
			t.Errorf("Write after the failure: %v, want %v", err, want)
		}
		if err := w.Close(); !errors.Is(err, want) {
			t.Errorf("Close after the failure: %v, want %v", err, want)
		}
		if !storageWriterCleared(w.(*storageWriter), compressor) {
			t.Error("writer keeps plaintext after the failure")
		}
	}

	random := randomData("errors", 400_000)
	for _, ct := range allCompressionTypes {
		if ct.isAuto() {
			continue
		}
		info := &StorageInfo{Created: time.Unix(0, 1), Compression: ct}
		for _, tc := range []struct {
			after int
			data  []byte
		}{
			{after: storageHeaderSize, data: random},
			{after: storageBlockSize, data: random},
			{after: 3 * storageBlockSize, data: random},
			{after: storageHeaderSize, data: random[:10]},
			// The writer ends the chunk before it adds the next part: as there is
			// too little room for one, and as the frame is full.
			{after: storageHeaderSize, data: append(dataWithRoom(t, info, 100), random...)},
			{after: storageHeaderSize, data: make([]byte, 2*storageFrameMaxData)},
		} {
			w, err := sc.NewWriter(&failingWriter{after: tc.after}, nil, info)
			if err != nil {
				t.Fatal(err)
			}
			check(w, tc.data, errFailingWriter)
		}
	}
}

// TestStorageCompression_SourceErrors checks that an error of the source of a
// compressed stream reaches the caller as it is, and not as a stream that
// does not open.
func TestStorageCompression_SourceErrors(t *testing.T) {
	t.Parallel()

	sc := newStorageCipher(t, CipherTypeAES256GCM)
	sealed, err := sc.Seal(randomData("source", 300_000), nil, &StorageInfo{Compression: CompressionTypeDeflate})
	if err != nil {
		t.Fatal(err)
	}
	r, err := sc.NewReader(io.MultiReader(bytes.NewReader(sealed[:2*storageBlockSize]), iotest.ErrReader(errFailingSource)), nil)
	if err == nil {
		_, err = io.Copy(io.Discard, r)
	}
	if !errors.Is(err, errFailingSource) || errors.Is(err, ErrDecryptionFailed) {
		t.Errorf("reader: %v, want the source's error", err)
	}

	source := &countingReaderAt{r: bytes.NewReader(sealed)}
	ra, err := sc.NewReaderAt(source, int64(len(sealed)), nil)
	if err != nil {
		t.Fatal(err)
	}
	source.err = errFailingSource
	if _, err := ra.ReadAt(make([]byte, 10), 100_000); !errors.Is(err, errFailingSource) || errors.Is(err, ErrDecryptionFailed) {
		t.Errorf("ReadAt: %v, want the source's error", err)
	}
}

// TestStorageCompression_KeyPeriods checks that a compressed stream changes
// keys at every key period and opens in every opener.
func TestStorageCompression_KeyPeriods(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		sc := newStorageCipher(t, ct)
		sc.(*storageCipher).periodBits = 1
		sealed := checkCompressed(t, sc, CompressionTypeDeflate, randomData("periods", 5*storageBlockSize), storageBlockSize)
		if chunks, _, _ := storageLayout(int64(len(sealed))); chunks < 5 {
			t.Fatalf("%s: sealed %d chunks, want 5 at least", ct, chunks)
		}
	}
}

// TestStorageCompression_Concurrent checks, under the race detector, that
// ReadAt calls of one reader of a compressed stream never race, also not with
// Burn, and return the data of their own range.
func TestStorageCompression_Concurrent(t *testing.T) {
	t.Parallel()

	sc := newStorageCipher(t, CipherTypeAES256GCM)
	data := mixedData(2 << 20)
	sealed, err := sc.Seal(data, nil, &StorageInfo{Compression: CompressionTypeDeflate})
	if err != nil {
		t.Fatal(err)
	}
	ra, err := sc.NewReaderAt(bytes.NewReader(sealed), int64(len(sealed)), nil)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 40 {
		off := i * 50_021
		wg.Go(func() {
			got := make([]byte, 1000)
			if _, err := ra.ReadAt(got, int64(off)); err != nil && !errors.Is(err, ErrBurned) {
				t.Errorf("ReadAt(%d): %v", off, err)
			} else if err == nil && !bytes.Equal(got, data[off:off+1000]) {
				t.Errorf("ReadAt(%d) returned other data", off)
			}
		})
		if i == 30 {
			wg.Go(sc.Burn)
		}
	}
	wg.Wait()
}

// TestStorageCompression_Reseal checks that sealing with the metadata that a
// stream opened with compresses again, as the comment of
// StorageInfo.Compression says, with the fast LZ4 also if the stream was sealed
// with the other, and that emptying the field stops that.
func TestStorageCompression_Reseal(t *testing.T) {
	t.Parallel()

	sc := newStorageCipher(t, CipherTypeAES256GCM)
	data := textData(10_000)
	seal := func(info *StorageInfo) []byte {
		t.Helper()

		sealed, err := sc.Seal(data, nil, info)
		if err != nil {
			t.Fatal(err)
		}
		return sealed
	}
	for _, ct := range allCompressionTypes {
		sealed := seal(&StorageInfo{Compression: ct})
		_, info, err := sc.Open(sealed, nil)
		if err != nil {
			t.Fatal(err)
		}
		again := len(seal(info))
		if fast := ct != CompressionTypeLZ4HC && ct != CompressionTypeAutoLZ4HC; fast && again != len(sealed) || !fast && again <= len(sealed) {
			t.Errorf("%s: sealed %d bytes, and again %d", ct, len(sealed), again)
		}
		if again := len(seal(info.withCompression(ct))); again != len(sealed) {
			t.Errorf("%s: sealed %d bytes, and again as before %d", ct, len(sealed), again)
		}
		if plain := len(seal(info.withCompression(""))); plain <= len(data) {
			t.Errorf("%s: sealed without compression to %d bytes", ct, plain)
		}
	}
}

// TestCompressionType checks which names are compression types, which one a
// stream names for each, and which leave the decision to the writer.
func TestCompressionType(t *testing.T) {
	t.Parallel()

	for ct, want := range map[CompressionType]struct {
		valid    bool
		inStream CompressionType
		auto     bool
	}{
		CompressionTypeDeflate:   {valid: true, inStream: "DEFLATE"},
		CompressionTypeAuto:      {valid: true, inStream: "DEFLATE", auto: true},
		CompressionTypeLZ4:       {valid: true, inStream: "LZ4"},
		CompressionTypeLZ4HC:     {valid: true, inStream: "LZ4"},
		CompressionTypeAutoLZ4:   {valid: true, inStream: "LZ4", auto: true},
		CompressionTypeAutoLZ4HC: {valid: true, inStream: "LZ4", auto: true},
		"":                       {},
		"deflate":                {inStream: "deflate"},
		"lz4":                    {inStream: "lz4"},
		"auto/DEFLATE":           {inStream: "auto/DEFLATE"},
	} {
		if ct.IsValid() != want.valid || ct.inStream() != want.inStream || ct.isAuto() != want.auto {
			t.Errorf("%q: valid %t, in a stream %q, auto %t, want %+v", ct, ct.IsValid(), ct.inStream(), ct.isAuto(), want)
		}
	}
}

// BenchmarkStorageCompression measures sealing and opening 4 MiB of text and
// of random data, and reading 4 KiB of it at a random offset, with every
// compression type and without, and reports how large the stream is next to
// the data.
func BenchmarkStorageCompression(b *testing.B) {
	const size, part = 4 << 20, 4096
	for _, kind := range []string{"text", "random"} {
		data := compressionData[kind](size)
		for _, compression := range append([]CompressionType{""}, allCompressionTypes...) {
			name := kind + "/none"
			if compression != "" {
				name = kind + "/" + compression.String()
			}
			sc := newStorageCipher(b, CipherTypeAES256GCM)
			info := &StorageInfo{Compression: compression}
			sealed, err := sc.Seal(data, nil, info)
			if err != nil {
				b.Fatal(err)
			}
			b.Run(name+"/Seal", func(b *testing.B) {
				b.SetBytes(size)
				for b.Loop() {
					if _, err := sc.Seal(data, nil, info); err != nil {
						b.Fatal(err)
					}
				}
				b.ReportMetric(100*float64(len(sealed))/size, "%size")
			})
			b.Run(name+"/Open", func(b *testing.B) {
				b.SetBytes(size)
				for b.Loop() {
					if _, _, err := sc.Open(sealed, nil); err != nil {
						b.Fatal(err)
					}
				}
			})
			b.Run(name+"/ReadAt", func(b *testing.B) {
				ra, err := sc.NewReaderAt(bytes.NewReader(sealed), int64(len(sealed)), nil)
				if err != nil {
					b.Fatal(err)
				}
				offsets := randomData("offsets", 4096)
				buf := make([]byte, part)
				b.SetBytes(part)
				for i := 0; b.Loop(); i = (i + 4) % len(offsets) {
					off := int64(binary.BigEndian.Uint32(offsets[i:])) % (size - part)
					if _, err := ra.ReadAt(buf, off); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
