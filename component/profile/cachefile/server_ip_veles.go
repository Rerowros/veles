package cachefile

import (
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/bbolt"
)

// P108: the last addresses of the proxy servers.
var bucketServerIP = []byte("serverip")

func (c *CacheFile) ServerIPs() map[string]string {
	records := map[string]string{}
	if c.DB == nil {
		return records
	}
	_ = c.DB.View(func(t *bbolt.Tx) error {
		if bucket := t.Bucket(bucketServerIP); bucket != nil {
			return bucket.ForEach(func(k, v []byte) error {
				records[string(k)] = string(v)
				return nil
			})
		}
		return nil
	})
	return records
}

// SetServerIP writes one record, an empty one is deleted.
func (c *CacheFile) SetServerIP(key, value string) {
	if c.DB == nil {
		return
	}
	err := c.DB.Batch(func(t *bbolt.Tx) error {
		bucket, err := t.CreateBucketIfNotExists(bucketServerIP)
		if err != nil {
			return err
		}
		if value == "" {
			return bucket.Delete([]byte(key))
		}
		return bucket.Put([]byte(key), []byte(value))
	})
	if err != nil {
		log.Warnln("[CacheFile] write cache to %s failed: %s", c.DB.Path(), err.Error())
	}
}
