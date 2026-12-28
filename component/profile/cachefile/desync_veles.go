package cachefile

import (
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/bbolt"
)

// P68: what desync-auto has learned about networks and sites.
var bucketDesync = []byte("desync")

func (c *CacheFile) DesyncRecords() map[string][]byte {
	records := map[string][]byte{}
	if c.DB == nil {
		return records
	}
	_ = c.DB.View(func(t *bbolt.Tx) error {
		bucket := t.Bucket(bucketDesync)
		if bucket == nil {
			return nil
		}
		return bucket.ForEach(func(k, v []byte) error {
			records[string(k)] = append([]byte(nil), v...)
			return nil
		})
	})
	return records
}

// SetDesyncRecords writes the records, a nil one is deleted.
func (c *CacheFile) SetDesyncRecords(records map[string][]byte) {
	if c.DB == nil || len(records) == 0 {
		return
	}
	err := c.DB.Batch(func(t *bbolt.Tx) error {
		bucket, err := t.CreateBucketIfNotExists(bucketDesync)
		if err != nil {
			return err
		}
		for k, v := range records {
			if v == nil {
				err = bucket.Delete([]byte(k))
			} else {
				err = bucket.Put([]byte(k), v)
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		log.Warnln("[CacheFile] write cache to %s failed: %s", c.DB.Path(), err.Error())
	}
}
