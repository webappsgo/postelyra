package avatar

import (
	"bytes"
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"image/draw"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"sort"

	"golang.org/x/image/bmp"
	xdraw "golang.org/x/image/draw"
	"golang.org/x/image/webp"
)

const (
	MaxUploadBytes = 2 << 20
	maxImagePixels = 16 << 20
)

var (
	ErrInvalidImage  = errors.New("avatar must be a supported raster image")
	ErrImageTooSmall = errors.New("avatar dimensions must be at least 64 by 64 pixels")
	ErrImageTooLarge = errors.New("avatar dimensions exceed the processing limit")
)

type Variant struct {
	Name string
	PNG  []byte
}

func init() {
	image.RegisterFormat("gif", "GIF8?a", gif.Decode, gif.DecodeConfig)
	image.RegisterFormat("jpeg", "\xff\xd8\xff", jpeg.Decode, jpeg.DecodeConfig)
	image.RegisterFormat("png", "\x89PNG\r\n\x1a\n", png.Decode, png.DecodeConfig)
	image.RegisterFormat("bmp", "BM", bmp.Decode, bmp.DecodeConfig)
	image.RegisterFormat("webp", "RIFF????WEBP", webp.Decode, webp.DecodeConfig)
	image.RegisterFormat("ico", "\x00\x00\x01\x00", decodeICO, decodeICOConfig)
}

func Process(data []byte) ([]Variant, error) {
	if len(data) == 0 || len(data) > MaxUploadBytes {
		return nil, ErrInvalidImage
	}
	config, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || !supportedFormat(format) || config.Width < 64 || config.Height < 64 {
		if err == nil && supportedFormat(format) && (config.Width < 64 || config.Height < 64) {
			return nil, ErrImageTooSmall
		}
		return nil, ErrInvalidImage
	}
	if config.Width > maxImagePixels/config.Height {
		return nil, ErrImageTooLarge
	}
	decoded, decodedFormat, err := image.Decode(bytes.NewReader(data))
	if err != nil || decodedFormat != format {
		return nil, ErrInvalidImage
	}
	imageBounds := decoded.Bounds()
	side := imageBounds.Dx()
	if imageBounds.Dy() < side {
		side = imageBounds.Dy()
	}
	if side > 1024 {
		side = 1024
	}
	left := imageBounds.Min.X + (imageBounds.Dx()-min(imageBounds.Dx(), imageBounds.Dy()))/2
	top := imageBounds.Min.Y + (imageBounds.Dy()-min(imageBounds.Dx(), imageBounds.Dy()))/2
	cropSize := min(imageBounds.Dx(), imageBounds.Dy())
	cropped := image.NewRGBA(image.Rect(0, 0, cropSize, cropSize))
	draw.Draw(cropped, cropped.Bounds(), decoded, image.Pt(left, top), draw.Src)

	sizes := []struct {
		name string
		size int
	}{{"original", side}, {"256", 256}, {"128", 128}, {"64", 64}, {"32", 32}}
	variants := make([]Variant, 0, len(sizes))
	for _, item := range sizes {
		resized := image.NewRGBA(image.Rect(0, 0, item.size, item.size))
		xdraw.CatmullRom.Scale(resized, resized.Bounds(), cropped, cropped.Bounds(), xdraw.Over, nil)
		var output bytes.Buffer
		if err := png.Encode(&output, resized); err != nil {
			return nil, errors.New("avatar image could not be encoded")
		}
		variants = append(variants, Variant{Name: item.name, PNG: output.Bytes()})
	}
	return variants, nil
}

func supportedFormat(format string) bool {
	switch format {
	case "png", "jpeg", "gif", "bmp", "webp", "ico":
		return true
	default:
		return false
	}
}

func decodeICO(reader io.Reader) (image.Image, error) {
	data, err := io.ReadAll(io.LimitReader(reader, MaxUploadBytes+1))
	if err != nil || len(data) > MaxUploadBytes {
		return nil, ErrInvalidImage
	}
	return decodeLargestValidICOEntry(data)
}

func decodeICOConfig(reader io.Reader) (image.Config, error) {
	data, err := io.ReadAll(io.LimitReader(reader, MaxUploadBytes+1))
	if err != nil || len(data) > MaxUploadBytes {
		return image.Config{}, ErrInvalidImage
	}
	decoded, err := decodeLargestValidICOEntry(data)
	if err != nil {
		return image.Config{}, err
	}
	return image.Config{ColorModel: color.RGBAModel, Width: decoded.Bounds().Dx(), Height: decoded.Bounds().Dy()}, nil
}

type icoEntry struct {
	payload []byte
	width   int
	height  int
	area    int
}

func decodeLargestValidICOEntry(data []byte) (image.Image, error) {
	if len(data) < 22 || binary.LittleEndian.Uint16(data[0:2]) != 0 || binary.LittleEndian.Uint16(data[2:4]) != 1 {
		return nil, ErrInvalidImage
	}
	count := int(binary.LittleEndian.Uint16(data[4:6]))
	if count < 1 || 6+count*16 > len(data) {
		return nil, ErrInvalidImage
	}
	entries := make([]icoEntry, 0, count)
	for index := 0; index < count; index++ {
		entry := data[6+index*16 : 6+(index+1)*16]
		width, height := int(entry[0]), int(entry[1])
		if width == 0 {
			width = 256
		}
		if height == 0 {
			height = 256
		}
		length := uint64(binary.LittleEndian.Uint32(entry[8:12]))
		offset := uint64(binary.LittleEndian.Uint32(entry[12:16]))
		if length == 0 || offset > uint64(len(data)) || length > uint64(len(data))-offset {
			continue
		}
		entries = append(entries, icoEntry{payload: data[offset : offset+length], width: width, height: height, area: width * height})
	}
	sort.SliceStable(entries, func(left, right int) bool {
		return entries[left].area > entries[right].area
	})
	for _, entry := range entries {
		decoded, err := decodeICOEntry(entry.payload, entry.width, entry.height)
		if err == nil {
			return decoded, nil
		}
	}
	return nil, ErrInvalidImage
}

func decodeICOEntry(payload []byte, width, height int) (image.Image, error) {
	if len(payload) >= 8 && bytes.Equal(payload[:8], []byte("\x89PNG\r\n\x1a\n")) {
		decoded, err := png.Decode(bytes.NewReader(payload))
		if err != nil || decoded.Bounds().Dx() != width || decoded.Bounds().Dy() != height {
			return nil, ErrInvalidImage
		}
		return decoded, nil
	}
	return decodeICOBMP(payload, width, height)
}

func decodeICOBMP(payload []byte, width, height int) (image.Image, error) {
	if len(payload) < 40 {
		return nil, ErrInvalidImage
	}
	headerSize := binary.LittleEndian.Uint32(payload[:4])
	if headerSize < 40 || uint64(headerSize) > uint64(len(payload)) {
		return nil, ErrInvalidImage
	}
	dibWidth := int32(binary.LittleEndian.Uint32(payload[4:8]))
	dibHeight := int32(binary.LittleEndian.Uint32(payload[8:12]))
	if dibWidth != int32(width) || dibHeight != int32(height*2) || dibHeight <= 0 {
		return nil, ErrInvalidImage
	}
	binary.LittleEndian.PutUint32(payload[8:12], uint32(height))
	bitDepth := binary.LittleEndian.Uint16(payload[14:16])
	colorsUsed := binary.LittleEndian.Uint32(payload[32:36])
	paletteCount := uint32(0)
	if bitDepth <= 8 {
		paletteCount = uint32(1) << bitDepth
		if colorsUsed > 0 {
			paletteCount = colorsUsed
		}
	}
	pixelOffset := uint64(14) + uint64(headerSize) + uint64(paletteCount)*4
	fileSize := uint64(14) + uint64(len(payload))
	if pixelOffset > fileSize || fileSize > uint64(^uint32(0)) {
		return nil, ErrInvalidImage
	}
	wrapped := make([]byte, int(fileSize))
	copy(wrapped[0:2], "BM")
	binary.LittleEndian.PutUint32(wrapped[2:6], uint32(fileSize))
	binary.LittleEndian.PutUint32(wrapped[10:14], uint32(pixelOffset))
	copy(wrapped[14:], payload)
	decoded, err := bmp.Decode(bytes.NewReader(wrapped))
	if err != nil || decoded.Bounds().Dx() != width || decoded.Bounds().Dy() != height {
		return nil, ErrInvalidImage
	}
	return decoded, nil
}
