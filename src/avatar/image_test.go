package avatar

import (
	"bytes"
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"image/png"
	"testing"

	"golang.org/x/image/bmp"
)

func TestProcessResizesAndCenterCropsSupportedRaster(t *testing.T) {
	source := image.NewRGBA(image.Rect(0, 0, 80, 64))
	for y := 0; y < 64; y++ {
		for x := 0; x < 80; x++ {
			source.Set(x, y, color.RGBA{R: uint8(x), G: uint8(y), A: 255})
		}
	}
	var encoded bytes.Buffer
	if err := png.Encode(&encoded, source); err != nil {
		t.Fatal(err)
	}

	variants, err := Process(encoded.Bytes())
	if err != nil {
		t.Fatalf("Process(PNG) error = %v", err)
	}
	wantNames := []string{"original", "256", "128", "64", "32"}
	wantSizes := []int{64, 256, 128, 64, 32}
	if len(variants) != len(wantNames) {
		t.Fatalf("variant count = %d, want %d", len(variants), len(wantNames))
	}
	for index, variant := range variants {
		if variant.Name != wantNames[index] {
			t.Errorf("variant %d name = %q, want %q", index, variant.Name, wantNames[index])
		}
		decoded, err := png.Decode(bytes.NewReader(variant.PNG))
		if err != nil {
			t.Fatalf("decode %s variant: %v", variant.Name, err)
		}
		if decoded.Bounds().Dx() != wantSizes[index] || decoded.Bounds().Dy() != wantSizes[index] {
			t.Errorf("%s dimensions = %v, want %dx%d", variant.Name, decoded.Bounds(), wantSizes[index], wantSizes[index])
		}
	}
}

func TestProcessSupportsBMPAndICO(t *testing.T) {
	source := image.NewRGBA(image.Rect(0, 0, 64, 64))
	var bmpData bytes.Buffer
	if err := bmp.Encode(&bmpData, source); err != nil {
		t.Fatal(err)
	}
	if _, err := Process(bmpData.Bytes()); err != nil {
		t.Fatalf("Process(BMP) error = %v", err)
	}

	var pngData bytes.Buffer
	if err := png.Encode(&pngData, source); err != nil {
		t.Fatal(err)
	}
	ico := make([]byte, 22+pngData.Len())
	binary.LittleEndian.PutUint16(ico[2:4], 1)
	binary.LittleEndian.PutUint16(ico[4:6], 1)
	ico[6] = 64
	ico[7] = 64
	binary.LittleEndian.PutUint16(ico[10:12], 1)
	binary.LittleEndian.PutUint16(ico[12:14], 32)
	binary.LittleEndian.PutUint32(ico[14:18], uint32(pngData.Len()))
	binary.LittleEndian.PutUint32(ico[18:22], 22)
	copy(ico[22:], pngData.Bytes())
	if _, err := Process(ico); err != nil {
		t.Fatalf("Process(ICO with PNG payload) error = %v", err)
	}
}

func TestProcessSelectsLargestICOEntry(t *testing.T) {
	encode := func(size int) []byte {
		var output bytes.Buffer
		if err := png.Encode(&output, image.NewRGBA(image.Rect(0, 0, size, size))); err != nil {
			t.Fatal(err)
		}
		return output.Bytes()
	}
	small, large := encode(32), encode(64)
	dataOffset := 6 + 2*16
	ico := make([]byte, dataOffset+len(small)+len(large))
	binary.LittleEndian.PutUint16(ico[2:4], 1)
	binary.LittleEndian.PutUint16(ico[4:6], 2)
	for index, item := range []struct {
		size int
		data []byte
	}{{32, small}, {64, large}} {
		entry := ico[6+index*16 : 6+(index+1)*16]
		entry[0], entry[1] = byte(item.size), byte(item.size)
		binary.LittleEndian.PutUint32(entry[8:12], uint32(len(item.data)))
		binary.LittleEndian.PutUint32(entry[12:16], uint32(dataOffset))
		copy(ico[dataOffset:], item.data)
		dataOffset += len(item.data)
	}
	variants, err := Process(ico)
	if err != nil {
		t.Fatalf("Process(multi-entry ICO) error = %v", err)
	}
	original, err := png.Decode(bytes.NewReader(variants[0].PNG))
	if err != nil {
		t.Fatal(err)
	}
	if original.Bounds().Dx() != 64 || original.Bounds().Dy() != 64 {
		t.Fatalf("original variant dimensions = %v, want 64x64", original.Bounds())
	}
}

func TestProcessFallsBackWhenLargestICOEntryIsInvalid(t *testing.T) {
	var validPNG bytes.Buffer
	if err := png.Encode(&validPNG, image.NewRGBA(image.Rect(0, 0, 64, 64))); err != nil {
		t.Fatal(err)
	}
	invalidPayload := []byte("invalid icon image data")
	validPayload := validPNG.Bytes()
	dataOffset := 6 + 2*16
	ico := make([]byte, dataOffset+len(invalidPayload)+len(validPayload))
	binary.LittleEndian.PutUint16(ico[2:4], 1)
	binary.LittleEndian.PutUint16(ico[4:6], 2)
	entries := []struct {
		size    int
		payload []byte
	}{{128, invalidPayload}, {64, validPayload}}
	for index, item := range entries {
		entry := ico[6+index*16 : 6+(index+1)*16]
		entry[0], entry[1] = byte(item.size), byte(item.size)
		binary.LittleEndian.PutUint32(entry[8:12], uint32(len(item.payload)))
		binary.LittleEndian.PutUint32(entry[12:16], uint32(dataOffset))
		copy(ico[dataOffset:], item.payload)
		dataOffset += len(item.payload)
	}
	variants, err := Process(ico)
	if err != nil {
		t.Fatalf("Process(ICO with invalid largest entry) error = %v", err)
	}
	original, err := png.Decode(bytes.NewReader(variants[0].PNG))
	if err != nil {
		t.Fatal(err)
	}
	if original.Bounds().Dx() != 64 || original.Bounds().Dy() != 64 {
		t.Fatalf("original variant dimensions = %v, want 64x64", original.Bounds())
	}
}

func TestProcessRejectsInvalidSmallAndOversizedImages(t *testing.T) {
	if _, err := Process([]byte("not an image")); !errors.Is(err, ErrInvalidImage) {
		t.Fatalf("Process(invalid) error = %v, want ErrInvalidImage", err)
	}
	small := image.NewRGBA(image.Rect(0, 0, 32, 64))
	var smallData bytes.Buffer
	if err := png.Encode(&smallData, small); err != nil {
		t.Fatal(err)
	}
	if _, err := Process(smallData.Bytes()); !errors.Is(err, ErrImageTooSmall) {
		t.Fatalf("Process(small) error = %v, want ErrImageTooSmall", err)
	}
	if _, err := Process(make([]byte, MaxUploadBytes+1)); !errors.Is(err, ErrInvalidImage) {
		t.Fatalf("Process(oversized) error = %v, want ErrInvalidImage", err)
	}
}
