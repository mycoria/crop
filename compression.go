package crop

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"

	"github.com/klauspost/compress/flate"
	"github.com/pierrec/lz4/v4"
)

// CompressionType identifies how a StorageCipher compresses the data of a
// stream before it seals it, as StorageInfo asks for. It is no cryptographic
// algorithm, and not on the allow list. To refuse a type, open streams with
// NewReader or NewReaderAt, which decompress nothing before the first read, and
// check the Compression that Info names. Open decompresses the data before it
// returns the metadata.
//
// Compression is off unless the caller asks for it, as it reveals more than
// encryption alone:
//
//   - The size of a stream shows how well its data compresses. If an attacker
//     can put data of their choice next to a secret in one stream, and sees
//     the stream's size, they can guess the secret piece by piece, as the
//     CRIME and BREACH attacks do. Don't compress such data.
//   - Which blocks ReadAt fetches for a range, and when a writer writes each,
//     shows the same for every region of the data. Hiding the size of the
//     stream does not hide that from whoever stores or carries it.
//   - Compressing and decompressing take a time that depends on the data, so
//     don't compress keys, which are too short to gain much from it.
//
// The types compare as follows. The size is that of the stream in percent of
// its data, the speeds are those of one core, with AES-256-GCM, and the last
// column is the time that ReadAt takes for 4 KiB somewhere in a large stream,
// without that of the source:
//
//	type     data            size     seal        open        4 KiB
//	empty    any             100%     3000 MB/s   3000 MB/s    20 µs
//	DEFLATE  source code      28%      170 MB/s    440 MB/s   150 µs
//	DEFLATE  JSON             10%      490 MB/s   1200 MB/s
//	DEFLATE  programs         42%      120 MB/s    360 MB/s
//	LZ4      source code      43%      360 MB/s   as empty     25 µs
//	LZ4      JSON             16%     1300 MB/s   as empty
//	LZ4      programs         57%      310 MB/s   as empty
//	LZ4-HC   source code      36%      120 MB/s   as empty     25 µs
//	LZ4-HC   JSON             13%      200 MB/s   as empty
//	LZ4-HC   programs         51%       55 MB/s   as empty
//	each     random          100%     2000 MB/s   as empty
//
// The auto types seal and open data that compresses as the type that they
// choose does, and random data as without compression.
//
// The numbers are from an ARM processor, and vary with the processor and the
// data. BenchmarkStorageCompression measures made-up text and random data.
type CompressionType string

const (
	// CompressionTypeDeflate compresses the data with DEFLATE (RFC 1951), the
	// algorithm of gzip and ZIP, at level 6 of github.com/klauspost/compress.
	//
	//   - It suits data that is stored to save room and mostly read as a
	//     whole, such as backups, logs and exports.
	//   - It opens slowly next to encryption alone.
	//   - It gains nothing on data that is compressed already, such as images,
	//     videos and archives. It stores what does not get smaller as it is,
	//     which grows by less than 0.1%.
	//   - A writer takes about 1.2 MiB of memory more than without
	//     compression, a reader 100 KiB, and a call of ReadAt 40 KiB.
	//   - On amd64, arm64, ppc64le and riscv64, the compressor accesses memory
	//     without bounds checks, through unsafe, unless the program is built
	//     with the tag nounsafe, or with purego, which the FIPS 140-3 mode of
	//     Go refuses. The decompressor of the version in go.mod does not.
	CompressionTypeDeflate CompressionType = "DEFLATE"
	// CompressionTypeAuto compresses the data with DEFLATE, but only if that
	// pays: it compresses the first 64 KiB of the data, or all of it if it is
	// shorter, and goes on if they shrink by 5% or more. The bytes that naming
	// the compression adds to the metadata, 20 for DEFLATE and 16 for LZ4, and
	// the 16 of the headers count too, so that short data has to shrink by
	// more. A stream names what became of it, DEFLATE or no compression, and
	// never this type.
	//
	//   - It suits data of unknown kind, such as the files of a backup: what
	//     does not compress is sealed and opened at about the speed of a
	//     stream without compression.
	//   - It misjudges data whose start is unlike the rest, such as an archive
	//     that starts with a long table of contents.
	CompressionTypeAuto CompressionType = "auto"
	// CompressionTypeLZ4 compresses the data with LZ4, in its block format, by
	// the fast compressor of github.com/pierrec/lz4.
	//
	//   - It suits data that is read often, or in small pieces, and data that
	//     is written faster than DEFLATE compresses.
	//   - It opens at about the speed of a stream without compression, but
	//     compresses less than DEFLATE: it shortens only what repeats, and so
	//     gains nothing on keys in hex or base64, which DEFLATE makes a quarter
	//     smaller.
	//   - It gains nothing on data that is compressed already, either, which it
	//     stores as DEFLATE does.
	//   - A writer takes about 300 KiB of memory more than without
	//     compression, a reader 64 KiB, and a call of ReadAt nothing.
	//   - The writer decompresses what it compressed, and stores the data as it
	//     is if that is not what came out, so that an error of the compressor
	//     loses no data.
	//   - On amd64, arm64 and arm, the decompressor is written in assembly,
	//     without the bounds checks of Go, and on amd64 and arm64, the fast
	//     compressor reads the data without them, through unsafe, unless the
	//     program is built with the tag noasm, or with purego, which the FIPS
	//     140-3 mode of Go refuses.
	CompressionTypeLZ4 CompressionType = "LZ4"
	// CompressionTypeLZ4HC compresses the data with LZ4 too, but by the
	// high-compression compressor of github.com/pierrec/lz4, at level 9.
	//
	//   - It suits data that is written once and read often: it takes less
	//     room than with CompressionTypeLZ4 and opens as fast, but it seals
	//     slower than with DEFLATE.
	//   - A stream names CompressionTypeLZ4, as readers need not know which
	//     compressor made it. Sealing with the metadata of an opened stream
	//     therefore compresses with the fast one: set this type again.
	//   - A writer takes about 450 KiB of memory more than without compression.
	//   - The other attributes are those of CompressionTypeLZ4.
	CompressionTypeLZ4HC CompressionType = "LZ4-HC"
	// CompressionTypeAutoLZ4 compresses the data as CompressionTypeLZ4 does,
	// but only if that pays, which it decides as CompressionTypeAuto does. A
	// stream names CompressionTypeLZ4 or no compression.
	CompressionTypeAutoLZ4 CompressionType = "auto/LZ4"
	// CompressionTypeAutoLZ4HC compresses the data as CompressionTypeLZ4HC
	// does, but only if that pays, which it decides as CompressionTypeAuto
	// does. A stream names CompressionTypeLZ4 or no compression.
	CompressionTypeAutoLZ4HC CompressionType = "auto/LZ4-HC"
)

// IsValid returns whether this compression type is supported.
func (ct CompressionType) IsValid() bool {
	switch ct {
	case CompressionTypeDeflate, CompressionTypeAuto,
		CompressionTypeLZ4, CompressionTypeLZ4HC, CompressionTypeAutoLZ4, CompressionTypeAutoLZ4HC:
		return true
	}
	return false
}

func (ct CompressionType) String() string {
	return string(ct)
}

// inStream returns the type that a stream names whose data was compressed as
// this type asks for: the one that tells readers how to decompress it.
func (ct CompressionType) inStream() CompressionType {
	switch ct {
	case CompressionTypeDeflate, CompressionTypeAuto:
		return CompressionTypeDeflate
	case CompressionTypeLZ4, CompressionTypeLZ4HC, CompressionTypeAutoLZ4, CompressionTypeAutoLZ4HC:
		return CompressionTypeLZ4
	}
	return ct
}

// isAuto returns whether the writer decides on compression by the data.
func (ct CompressionType) isAuto() bool {
	return ct == CompressionTypeAuto || ct == CompressionTypeAutoLZ4 || ct == CompressionTypeAutoLZ4HC
}

const (
	// storagePartSize is how much data each part of a frame holds, but for its
	// last. Each part is compressed on its own, so that a reader decompresses
	// only the parts that it needs, and never more than this at once.
	storagePartSize = 1 << 16
	// storagePartHeaderSize is the size of a part's header: the size of what
	// follows it, whose highest bit, storagePartStored, tells that this is the
	// data as it is.
	storagePartHeaderSize = 4
	storagePartStored     = 1 << 31
	// storageFrameHeaderSize is the size of a frame's header: the offset of
	// its data in the data of the stream, and the length of its data.
	storageFrameHeaderSize = 8 + 4
	// storageFrameMaxData bounds the data of a frame, so that a reader never
	// decompresses more than that for a chunk.
	storageFrameMaxData = 16 * storagePartSize
	// storageFrameMinRoom is the room in a chunk below which a frame that
	// holds data takes no part that does not fit as a whole.
	storageFrameMinRoom = 256
	// storageFitTries is how often the writer tries to compress as much data
	// as should fit into what is left of a chunk, before it takes only as much
	// as is sure to fit.
	storageFitTries = 4
	// storageFlateLevel is the level that the writer compresses with DEFLATE.
	// It is not part of the format: a reader decompresses the output of every
	// level alike.
	storageFlateLevel = 6
	// storageGuesses is how many chunks ReadAt opens at a guess to find an
	// offset before it halves what is left, so that very uneven data cannot
	// make it open chunk after chunk.
	storageGuesses = 16
	// storageMaxBoundaries bounds what a storageOffsets remembers to 64 KiB.
	storageMaxBoundaries = 4096
)

var (
	// errStorageFrame is returned for a chunk of a compressed stream that no
	// writer seals.
	errStorageFrame = fmt.Errorf("%w: invalid compressed chunk", ErrDecryptionFailed)
	// errStoragePartLarger stops compressing a part that does not get smaller.
	errStoragePartLarger = errors.New("compressed part not smaller than its data")
)

// storageFrame is what the plaintext of a compressed stream's chunk holds, in
// the first chunk after the metadata: a header, the parts of the frame's data,
// and in every chunk but the last zero bytes, which fill the chunk's block.
type storageFrame struct {
	// offset is where the frame's data starts in the data of the stream, and
	// length its size: at least 1, but for the only frame of an empty stream.
	offset, length int64
	// parts are the parts of a frame that a reader opened. They share the
	// memory of the chunk's plaintext.
	parts []storagePart
}

// storagePart is a part of a frame: size bytes of data, which body holds
// compressed, or as they are if stored is set.
type storagePart struct {
	body   []byte
	size   int
	stored bool
}

// put writes the header to the start of b.
func (f storageFrame) put(b []byte) {
	binary.BigEndian.PutUint64(b, uint64(f.offset))     //nolint:gosec // Offsets are not negative.
	binary.BigEndian.PutUint32(b[8:], uint32(f.length)) //nolint:gosec // Lengths are at most storageFrameMaxData.
}

// end returns where the frame's data ends in the data of the stream.
func (f storageFrame) end() int64 {
	return f.offset + f.length
}

// splitStorageFrame returns the frame in the plaintext of the chunk with the
// index, after the metadata, once it checked all of it but what the parts
// decompress to.
func splitStorageFrame(plaintext []byte, index int64, last bool) (storageFrame, error) {
	if len(plaintext) < storageFrameHeaderSize {
		return storageFrame{}, errStorageFrame
	}
	offset := binary.BigEndian.Uint64(plaintext)
	length := binary.BigEndian.Uint32(plaintext[8:])
	switch {
	case length > storageFrameMaxData:
		// Refuse it before decompressing, so that a chunk cannot make a reader
		// decompress without bound.
		return storageFrame{}, errStorageFrame
	case length == 0 && (!last || index > 0):
		return storageFrame{}, errStorageFrame
	case offset < uint64(index) || offset > uint64(index)*storageFrameMaxData: //nolint:gosec // Indexes are not negative.
		// Every frame before this one holds 1 byte up to storageFrameMaxData.
		// This also keeps sums of offsets and lengths from overflowing.
		return storageFrame{}, errStorageFrame
	}

	frame := storageFrame{offset: int64(offset), length: int64(length)} //nolint:gosec // At most 2⁵².
	rest := plaintext[storageFrameHeaderSize:]
	for left := int(length); left > 0; {
		if len(rest) < storagePartHeaderSize {
			return storageFrame{}, errStorageFrame
		}
		header := binary.BigEndian.Uint32(rest)
		rest = rest[storagePartHeaderSize:]
		part := storagePart{size: min(left, storagePartSize), stored: header&storagePartStored != 0}
		size := int(header &^ storagePartStored)
		// A compressed part is smaller than its data: writers store any other
		// as it is, so a larger one is only there to waste a reader's time.
		if size > len(rest) || part.stored && size != part.size || !part.stored && size >= part.size {
			return storageFrame{}, errStorageFrame
		}
		part.body, rest = rest[:size], rest[size:]
		frame.parts = append(frame.parts, part)
		left -= part.size
	}
	// Nothing but the padding that a writer adds may follow.
	if !allZero(rest) || last && len(rest) > 0 {
		return storageFrame{}, errStorageFrame
	}
	return frame, nil
}

// storageCompressor compresses the data of a storage writer into the parts of
// frames.
type storageCompressor struct {
	// flate compresses with DEFLATE. For LZ4, it is nil, lz4 compresses a
	// block with either lz4Fast or lz4HC, and check holds what that
	// decompresses to. Their tables hold a hash of the data at almost every
	// position, from which most of the last part can be reconstructed.
	flate   *flate.Writer
	lz4     func(src, dst []byte) (int, error)
	lz4Fast *lz4.Compressor
	lz4HC   *lz4.CompressorHC
	check   []byte
	// info is the encoded metadata that names the compression, and infoGrowth
	// how much longer that makes it. judging is whether the writer has yet to
	// decide on compression: until then, its chunk holds the shorter metadata.
	info       []byte
	infoGrowth int
	judging    bool

	// data holds the data that is in no part yet, up to storagePartSize of it.
	data []byte
	// part holds the part that pack made last, with its header, and limit is
	// how large it may get.
	part  []byte
	limit int
	// frame is the frame being filled, whose header is at start in the chunk.
	frame storageFrame
	start int
}

// newStorageCompressor returns the compressor of a writer that compresses its
// stream as the type asks for.
func newStorageCompressor(ct CompressionType, info []byte, infoGrowth int) *storageCompressor {
	c := &storageCompressor{
		info:       info,
		infoGrowth: infoGrowth,
		judging:    ct.isAuto(),
		data:       make([]byte, 0, storagePartSize),
		part:       make([]byte, 0, storagePartHeaderSize+storagePartSize),
	}
	// CompressBlock returns 0, or an error, for a block that does not fit into
	// dst, which packLZ4 then stores as it is. For blocks of at most 64 KiB, as
	// every part is, both LZ4 compressors keep their tables inside their
	// structs, which clear overwrites; a larger block would make the HC
	// compressor allocate tables that clear cannot reach. Level9 is its search
	// depth. flate's writer keeps a window of the data and its tables, which it
	// cannot clear.
	switch ct {
	case CompressionTypeLZ4, CompressionTypeAutoLZ4:
		c.lz4Fast = new(lz4.Compressor)
		c.lz4 = c.lz4Fast.CompressBlock
	case CompressionTypeLZ4HC, CompressionTypeAutoLZ4HC:
		c.lz4HC = &lz4.CompressorHC{Level: lz4.Level9}
		c.lz4 = c.lz4HC.CompressBlock
	default:
		c.flate, _ = flate.NewWriter(io.Discard, storageFlateLevel) // Fails only for a level outside -2 to 9.
	}
	if c.lz4 != nil {
		c.check = make([]byte, storagePartSize)
	}
	return c
}

// Write appends what flate writes to the part, and fails once the part is not
// smaller than its data.
func (c *storageCompressor) Write(p []byte) (int, error) {
	if len(c.part)+len(p) > c.limit {
		return 0, errStoragePartLarger
	}
	c.part = append(c.part, p...)
	return len(p), nil
}

// pack makes a part of the first n bytes of the data, and returns whether it
// stored them as they are, as they do not get smaller.
func (c *storageCompressor) pack(n int) bool {
	c.part = append(c.part[:0], make([]byte, storagePartHeaderSize)...)
	c.limit = storagePartHeaderSize + n - 1
	var smaller bool
	if c.lz4 != nil {
		smaller = c.packLZ4(c.data[:n])
	} else {
		smaller = c.packFlate(c.data[:n])
	}
	if !smaller {
		c.store(n)
		return true
	}
	binary.BigEndian.PutUint32(c.part, uint32(len(c.part)-storagePartHeaderSize)) //nolint:gosec // At most storagePartSize.
	return false
}

// packFlate appends the data to the part, compressed with DEFLATE, or returns
// false if that is not smaller.
func (c *storageCompressor) packFlate(data []byte) bool {
	// Reset discards the last part's state and error, though not the memory of
	// its window. Write and Close return the first error of c.Write, which
	// fails once the part is not smaller than its data.
	c.flate.Reset(c)
	_, err := c.flate.Write(data)
	if err == nil {
		err = c.flate.Close()
	}
	return err == nil // flate fails only if Write does.
}

// packLZ4 appends the data to the part, compressed with LZ4, or returns false
// if that is not smaller. It also returns false if the block does not
// decompress to the data, as the data would be lost otherwise.
func (c *storageCompressor) packLZ4(data []byte) bool {
	if len(data) == 0 {
		return false // Only a writer that judges an empty stream packs nothing.
	}
	size, err := c.lz4(data, c.part[len(c.part):c.limit])
	if err != nil {
		return false // The block does not fit. The compressor may also return 0.
	}
	c.part = c.part[:len(c.part)+size]
	// UncompressBlock fails on an invalid block, or one that decompresses to
	// more than dst holds, and returns 0 for an empty block. Comparing what it
	// returns with the data catches every other error of the compressor.
	n, err := lz4.UncompressBlock(c.part[storagePartHeaderSize:], c.check[:len(data)])
	return err == nil && bytes.Equal(c.check[:n], data) //nolint:forbidigo // Data that the caller asked to compress, which LZ4 branched on already.
}

// store makes a part that holds the first n bytes of the data as they are.
func (c *storageCompressor) store(n int) {
	c.part = binary.BigEndian.AppendUint32(c.part[:0], uint32(n)|storagePartStored) //nolint:gosec // At most storagePartSize.
	c.part = append(c.part, c.data[:n]...)
}

// worthwhile returns whether the part, which holds all the data so far, makes
// it at least 5% smaller, with what a compressed stream adds to it: the
// frame's header and the metadata's longer encoding.
func (c *storageCompressor) worthwhile() bool {
	size := len(c.part) + storageFrameHeaderSize + c.infoGrowth
	return size*100 <= len(c.data)*95
}

// clear clears the data that the compressor holds, but for what flate does. It
// ends the compressor.
func (c *storageCompressor) clear() {
	clear(c.data[:cap(c.data)])
	clear(c.part[:cap(c.part)])
	clear(c.check)
	// The zero values overwrite the LZ4 compressors' tables, which lie inside
	// their structs for blocks of a part's size (see newStorageCompressor).
	if c.lz4Fast != nil {
		*c.lz4Fast = lz4.Compressor{}
	}
	if c.lz4HC != nil {
		*c.lz4HC = lz4.CompressorHC{}
	}
}

// compress takes data for the next part, at most as much as that holds, and
// returns how much it took.
func (sw *storageWriter) compress(p []byte) int {
	c := sw.compressor
	n := min(len(p), storagePartSize-len(c.data))
	c.data = append(c.data, p[:n]...)
	if len(c.data) == storagePartSize {
		sw.endPart()
	}
	return n
}

// endPart adds a part with the data so far to the frame. If the chunk has no
// room for all of it, it adds what fits, writes the chunk, and leaves the rest
// for the next one, so that no chunk but that of an empty stream is empty. If
// the writer has yet to decide whether to compress, it does so first; if not,
// it writes the data as it is, and goes on without a compressor.
func (sw *storageWriter) endPart() {
	c := sw.compressor
	n := len(c.data)
	stored := c.pack(n)
	if c.judging {
		if !c.worthwhile() {
			sw.fill(c.data)
			sw.dropCompressor()
			return
		}
		sw.startCompressing()
	}

	room := storageChunkCap(sw.index) - len(sw.secrets.chunk)
	if c.frame.length == storageFrameMaxData || c.frame.length > 0 && len(c.part) > room && room < storageFrameMinRoom {
		sw.endFrame(false)
		if sw.err != nil {
			return
		}
		room = storageChunkCap(sw.index) - len(sw.secrets.chunk)
	}
	for tries := 0; len(c.part) > room; tries++ {
		// This much fits as it is.
		fits := room - storagePartHeaderSize
		if stored {
			// Data that does not get smaller is not worth another try.
			n = fits
			c.store(n)
			break
		}
		if tries < storageFitTries {
			// Take the share of the data that should fit, less a margin, as
			// less data compresses less well.
			fits = max(fits, int(int64(n)*int64(room)/int64(len(c.part))*97/100))
		}
		n = fits
		stored = c.pack(n)
	}
	sw.secrets.chunk = append(sw.secrets.chunk, c.part...)
	c.frame.length += int64(n)
	left := copy(c.data, c.data[n:])
	c.data = c.data[:left]
	if left > 0 {
		// Only the last part of a frame is shorter than the others.
		sw.endFrame(false)
	}
}

// startCompressing starts the stream's first chunk over as that of a
// compressed stream.
func (sw *storageWriter) startCompressing() {
	c := sw.compressor
	c.judging = false
	sw.secrets.chunk = appendStorageInfo(sw.secrets.chunk[:0], c.info)
	sw.startFrame()
}

// startFrame starts the next frame in what is left of the chunk.
func (sw *storageWriter) startFrame() {
	c := sw.compressor
	c.frame = storageFrame{offset: c.frame.end()}
	c.start = len(sw.secrets.chunk)
	sw.secrets.chunk = append(sw.secrets.chunk, make([]byte, storageFrameHeaderSize)...)
}

// endFrame writes the header of the frame being filled, and seals and writes
// its chunk; after a chunk that is not the last, it starts the next frame.
func (sw *storageWriter) endFrame(last bool) {
	sw.compressor.frame.put(sw.secrets.chunk[sw.compressor.start:])
	if !last {
		// Every chunk but the last fills its block.
		sw.secrets.chunk = append(sw.secrets.chunk, make([]byte, storageChunkCap(sw.index)-len(sw.secrets.chunk))...)
	}
	sw.flush(last)
	if !last && sw.err == nil {
		sw.startFrame()
	}
}

// dropCompressor clears the data that the compressor holds, if there is one,
// and goes on without it.
func (sw *storageWriter) dropCompressor() {
	if sw.compressor != nil {
		sw.compressor.clear()
		sw.compressor = nil
	}
}

// storageDecompressor decompresses one part after the other.
type storageDecompressor struct {
	// compression is the type that the stream names.
	compression CompressionType
	// r decompresses what body reads. Reusing the one keeps no more than its
	// window of the data in memory.
	r    io.ReadCloser
	body bytes.Reader
}

// open returns the data of the part, in buf, or in the memory of the part if
// it is stored. buf holds storagePartSize bytes at least.
func (d *storageDecompressor) open(part storagePart, buf []byte) ([]byte, error) {
	if part.stored {
		return part.body, nil
	}
	data := buf[:part.size]
	if d.compression == CompressionTypeLZ4 {
		// The block must hold the part's data exactly. UncompressBlock fails on
		// an invalid block, or one that decompresses to more than data holds,
		// and returns 0 for an empty one. On amd64, arm64 and arm it runs as
		// assembly, without the bounds checks of Go, but it only sees chunks
		// that authenticated, which only a holder of the key makes.
		if n, err := lz4.UncompressBlock(part.body, data); err != nil || n != part.size {
			return nil, errStorageFrame
		}
		return data, nil
	}
	d.body.Reset(part.body)
	if d.r == nil {
		// flate reads nothing past the end of the DEFLATE stream from a
		// reader that is an io.ByteReader, as a bytes.Reader is. Its reader
		// is a Resetter, whose Reset returns no error, and it fails on an
		// invalid stream.
		d.r = flate.NewReader(&d.body)
	} else if err := d.r.(flate.Resetter).Reset(&d.body, nil); err != nil {
		return nil, err
	}
	// The DEFLATE stream must hold the part's data exactly, and fill the part.
	// Never accept more, whatever it holds: flate's Read decodes into its
	// 32 KiB window, so it may decode up to that much past the data before the
	// second read refuses the part.
	if _, err := io.ReadFull(d.r, data); err != nil {
		return nil, errStorageFrame
	}
	var more [1]byte
	if _, err := io.ReadFull(d.r, more[:]); err != io.EOF || d.body.Len() > 0 {
		return nil, errStorageFrame
	}
	return data, nil
}

// startFrame takes the parts of the frame in the chunk that the reader opened
// last, or ends the reader if the frame is invalid.
func (sr *storageReader) startFrame() {
	// next drops the stream after its last chunk.
	frame, err := splitStorageFrame(sr.secrets.unread, int64(sr.index)-1, sr.stream == nil) //nolint:gosec // Indexes are at most storageMaxChunks.
	if err == nil && frame.offset != sr.offset {
		err = errStorageFrame
	}
	if err != nil {
		sr.fail(err)
		return
	}
	sr.offset = frame.end()
	sr.secrets.parts = frame.parts
	sr.secrets.unread = nil
}

// openPart decompresses the next part into unread, or ends the reader if that
// fails.
func (sr *storageReader) openPart() {
	data, err := sr.secrets.decompressor.open(sr.secrets.parts[0], sr.secrets.part)
	if err != nil {
		sr.fail(err)
		return
	}
	sr.secrets.parts = sr.secrets.parts[1:]
	sr.secrets.unread = data
}

// storageBoundary is where the data of a chunk of a compressed stream starts;
// after the last chunk, where the data of the stream ends.
type storageBoundary struct {
	chunk, offset int64
}

// storageOffsets holds the boundaries that a storageReaderAt knows of a
// compressed stream, from the chunks it opened, so that it opens few chunks to
// find an offset.
type storageOffsets struct {
	lock sync.Mutex
	// known holds the boundaries in the order of the stream, always the first
	// one and the one after the last chunk. Both numbers of each are larger
	// than those of the one before.
	known []storageBoundary
}

// newStorageOffsets returns the boundaries of a stream of the number of chunks
// with the first and the last frame, which may be the same.
func newStorageOffsets(chunks int64, first, last storageFrame) (*storageOffsets, error) {
	start, end := storageBoundary{0, 0}, storageBoundary{chunks, last.end()}
	second := storageBoundary{1, first.end()}
	if !first.fits(0, start, end) || chunks > 1 && !last.fits(chunks-1, second, end) {
		return nil, errStorageFrame
	}
	o := &storageOffsets{known: []storageBoundary{start, end}}
	o.add(second)
	o.add(storageBoundary{chunks - 1, last.offset})
	return o, nil
}

// around returns the nearest known boundaries around the position, which must
// lie within the data: the chunk that holds it is not before from and before
// to.
func (o *storageOffsets) around(pos int64) (from, to storageBoundary) {
	o.lock.Lock()
	defer o.lock.Unlock()

	i, _ := slices.BinarySearchFunc(o.known, pos+1, func(b storageBoundary, target int64) int {
		return cmp.Compare(b.offset, target)
	})
	return o.known[i-1], o.known[i]
}

// add remembers a boundary. If that would be too many, it forgets every
// second one first. It ignores one that is known, and one that contradicts
// those that are, which only a stream that no writer seals has.
func (o *storageOffsets) add(b storageBoundary) {
	o.lock.Lock()
	defer o.lock.Unlock()

	if len(o.known) >= storageMaxBoundaries {
		end := o.known[len(o.known)-1]
		kept := o.known[:0]
		for i := 0; i < len(o.known)-1; i += 2 {
			kept = append(kept, o.known[i])
		}
		o.known = append(kept, end)
	}
	i, found := slices.BinarySearchFunc(o.known, b.chunk, func(b storageBoundary, target int64) int {
		return cmp.Compare(b.chunk, target)
	})
	if found || o.known[i-1].offset >= b.offset || o.known[i].offset <= b.offset {
		return
	}
	o.known = slices.Insert(o.known, i, b)
}

// fits returns whether the frame of the chunk with the index can lie between
// the boundaries: the chunks between it and each boundary hold 1 byte at least.
func (f storageFrame) fits(index int64, from, to storageBoundary) bool {
	before, after := index-from.chunk, to.chunk-(index+1)
	gapBefore, gapAfter := f.offset-from.offset, to.offset-f.end()
	return gapBefore >= before && gapAfter >= after &&
		(before > 0 || gapBefore == 0) && (after > 0 || gapAfter == 0)
}

// openFrame opens the chunk with the index into the buffers, and returns its
// frame.
func (ra *storageReaderAt) openFrame(index int64, sealedBuf, plaintextBuf []byte) (storageFrame, error) {
	plaintext, err := ra.openChunk(index, sealedBuf, plaintextBuf)
	if err != nil {
		return storageFrame{}, err
	}
	if index == 0 {
		plaintext = plaintext[ra.dataStart:]
	}
	return splitStorageFrame(plaintext, index, index == ra.chunks-1)
}

// findFrame opens the chunk that holds the position, which must lie within the
// data, and returns its frame. It looks between the known boundaries, first
// where the chunk would be if all chunks between them held the same amount of
// data, as each chunk may be a request to a remote source.
func (ra *storageReaderAt) findFrame(pos int64, sealedBuf, plaintextBuf []byte) (storageFrame, error) {
	from, to := ra.offsets.around(pos)
	for opened := 0; ; opened++ {
		chunks := to.chunk - from.chunk
		index := from.chunk + chunks/2
		if opened < storageGuesses {
			share := float64(pos-from.offset) / float64(to.offset-from.offset)
			index = from.chunk + min(int64(float64(chunks)*share), chunks-1)
		}
		frame, err := ra.openFrame(index, sealedBuf, plaintextBuf)
		if err != nil {
			return storageFrame{}, err
		}
		// A frame that contradicts the boundaries is refused, so every chunk
		// opened leaves fewer between them, and the search ends.
		if !frame.fits(index, from, to) {
			return storageFrame{}, errStorageFrame
		}
		start, end := storageBoundary{index, frame.offset}, storageBoundary{index + 1, frame.end()}
		ra.offsets.add(start)
		ra.offsets.add(end)
		switch {
		case pos < frame.offset:
			to = start
		case pos >= frame.end():
			from = end
		default:
			return frame, nil
		}
	}
}

// readCompressedAt is ReadAt of a compressed stream, for an offset within the
// data.
func (ra *storageReaderAt) readCompressedAt(p []byte, off int64) (int, error) {
	sealedBuf := make([]byte, storageBlockSize)
	plaintextBuf := make([]byte, 0, storageChunkSize)
	defer clear(plaintextBuf[:cap(plaintextBuf)])
	defer clear(sealedBuf)

	// Each call has its own decompressor, as calls may be concurrent.
	d := storageDecompressor{compression: ra.info.compression()}
	n := 0
	for pos := off; n < len(p) && pos < ra.dataSize; {
		frame, err := ra.findFrame(pos, sealedBuf, plaintextBuf)
		if err != nil {
			return n, err
		}
		// Decompress the parts that hold the range, into the buffer of the
		// sealed chunk, which is opened. A part is as large as a block.
		start := frame.offset
		for _, part := range frame.parts {
			end := start + int64(part.size)
			if pos < end && n < len(p) {
				data, err := d.open(part, sealedBuf)
				if err != nil {
					return n, err
				}
				k := copy(p[n:], data[pos-start:])
				n += k
				pos += int64(k)
			}
			start = end
		}
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}
