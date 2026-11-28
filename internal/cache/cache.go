package cache

import (
	"sync"
	"time"
)

type Cache struct {
	mu    sync.RWMutex
	items map[string]*Item
}

type Item struct {
	Data      []byte
	UpdatedAt time.Time
}

func New() *Cache {
	return &Cache{
		items: make(map[string]*Item),
	}
}

func (c *Cache) Get(key string, ttl int) ([]byte, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	item, exists := c.items[key]
	if !exists {
		return nil, false
	}

	if time.Since(itemUpdatedAt(item)).Seconds() > float64(ttl) {
		return nil, false
	}

	return item.Data, true
}

func (c *Cache) Set(key string, data []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.items[key] = &Item{
		Data:      data,
		UpdatedAt: time.Now(),
	}
}

func (c *Cache) GetItem(key string) (*Item, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	item, exists := c.items[key]
	return item, exists
}

func (c *Cache) IsExpired(key string, ttl int) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()

	item, exists := c.items[key]
	if !exists {
		return true
	}

	return time.Since(itemUpdatedAt(item)).Seconds() > float64(ttl)
}

func itemUpdatedAt(item *Item) time.Time {
	return item.UpdatedAt
}
