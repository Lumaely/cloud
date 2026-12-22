package services

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
)

func TestNewS3StorageRejectsInvalidEndpoint(t *testing.T) {
	_, err := NewS3Storage(context.Background(), S3Config{Endpoint: "http://bad/endpoint", Bucket: "b"})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestS3StorageIntegration(t *testing.T) {
	endpoint := os.Getenv("MINIO_TEST_ENDPOINT")
	if endpoint == "" {
		t.Skip("MINIO_TEST_ENDPOINT not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cfg := S3Config{
		Endpoint:  endpoint,
		AccessKey: os.Getenv("MINIO_TEST_ACCESS_KEY"),
		SecretKey: os.Getenv("MINIO_TEST_SECRET_KEY"),
		Bucket:    "it-" + time.Now().Format("20060102150405"),
		Region:    "us-east-1",
	}
	s, err := NewS3Storage(ctx, cfg)
	if err != nil {
		t.Fatalf("NewS3Storage: %v", err)
	}
	t.Cleanup(func() { _ = s.client.RemoveBucket(context.Background(), cfg.Bucket) })

	if err := s.Upload(ctx, "user/entry/obj", strings.NewReader("hello"), 5); err != nil {
		t.Fatalf("Upload: %v", err)
	}
	info, err := s.client.StatObject(ctx, cfg.Bucket, "user/entry/obj", minio.StatObjectOptions{})
	if err != nil {
		t.Fatalf("StatObject: %v", err)
	}
	if info.Size != 5 || info.ContentType != "application/octet-stream" {
		t.Errorf("stat = size %d type %q", info.Size, info.ContentType)
	}

	obj, err := s.Download(ctx, "user/entry/obj")
	if err != nil {
		t.Fatalf("Download: %v", err)
	}
	obj.Seek(1, io.SeekStart)
	got, _ := io.ReadAll(obj)
	obj.Close()
	if string(got) != "ello" {
		t.Errorf("Download from offset 1 = %q", got)
	}

	if err := s.Delete(ctx, "user/entry/obj"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := s.Download(ctx, "user/entry/obj"); err == nil {
		t.Error("deleted object downloaded")
	}

	if err := s.EnsureBucket(ctx); err != nil {
		t.Errorf("EnsureBucket on existing bucket: %v", err)
	}

	for _, k := range []string{"a/1", "a/2", "b/1"} {
		if err := s.Upload(ctx, k, strings.NewReader("x"), 1); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeletePrefix(ctx, "a/"); err != nil {
		t.Fatalf("DeletePrefix: %v", err)
	}
	var left []string
	for obj := range s.client.ListObjects(ctx, cfg.Bucket, minio.ListObjectsOptions{Recursive: true}) {
		left = append(left, obj.Key)
	}
	if len(left) != 1 || left[0] != "b/1" {
		t.Errorf("objects after DeletePrefix = %v, want [b/1]", left)
	}
	_ = s.Delete(ctx, "b/1")

	wrongKey := cfg
	wrongKey.SecretKey = "wrong"
	if _, err := NewS3Storage(ctx, wrongKey); err == nil {
		t.Error("NewS3Storage accepted a wrong secret key")
	}
	noBucket := &S3Storage{client: s.client, bucket: cfg.Bucket + "-missing"}
	_, downloadErr := noBucket.Download(ctx, "k")
	for call, err := range map[string]error{
		"Upload":       noBucket.Upload(ctx, "k", strings.NewReader("x"), 1),
		"Download":     downloadErr,
		"Delete":       noBucket.Delete(ctx, "k"),
		"DeletePrefix": noBucket.DeletePrefix(ctx, "k"),
	} {
		if err == nil {
			t.Errorf("%s hid a storage error", call)
		}
	}
}
