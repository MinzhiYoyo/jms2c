package web

import (
	"net/http"
	"strconv"
)

// PageItem is one entry in the pagination control. Ellipsis entries have no
// number or URL.
type PageItem struct {
	Number   int
	URL      string
	Current  bool
	Ellipsis bool
}

// Pagination carries the current page, adjacent page URLs and the page window
// for templates.
type Pagination struct {
	Page    int
	Pages   int
	Total   int
	Limit   int
	PrevURL string
	NextURL string
	Items   []PageItem
}

// newPagination builds pagination for the default "page" query parameter.
func newPagination(r *http.Request, total, page, limit int) Pagination {
	return newPaginationParam(r, "page", total, page, limit)
}

// newPaginationParam builds pagination for an arbitrary query parameter. The
// system page uses rpage, epage and apage so its three blocks stay independent.
func newPaginationParam(r *http.Request, param string, total, page, limit int) Pagination {
	if page < 1 {
		page = 1
	}
	if limit < 1 {
		limit = 1
	}
	pages := (total + limit - 1) / limit
	if pages < 1 {
		pages = 1
	}
	p := Pagination{Page: page, Pages: pages, Total: total, Limit: limit}
	if page > 1 {
		p.PrevURL = pageURLParam(r, param, page-1)
	}
	if page < pages {
		p.NextURL = pageURLParam(r, param, page+1)
	}
	p.Items = pageItemsParam(r, param, page, pages)
	return p
}

// pageItems builds the visible page window: all pages up to seven, otherwise
// the first page, the current page +/- 1 and the last page, with ellipses for
// larger gaps. A gap of a single page is shown directly instead of an ellipsis.
func pageItems(r *http.Request, page, pages int) []PageItem {
	return pageItemsParam(r, "page", page, pages)
}

func pageItemsParam(r *http.Request, param string, page, pages int) []PageItem {
	if pages < 1 {
		return nil
	}
	if page < 1 {
		page = 1
	}
	if page > pages {
		page = pages
	}

	item := func(number int) PageItem {
		return PageItem{Number: number, URL: pageURLParam(r, param, number), Current: number == page}
	}

	if pages <= 7 {
		items := make([]PageItem, 0, pages)
		for i := 1; i <= pages; i++ {
			items = append(items, item(i))
		}
		return items
	}

	items := []PageItem{item(1)}
	start := page - 1
	if start < 2 {
		start = 2
	}
	end := page + 1
	if end > pages-1 {
		end = pages - 1
	}

	if start > 2 {
		if start == 3 {
			items = append(items, item(2))
		} else {
			items = append(items, PageItem{Ellipsis: true})
		}
	}
	for i := start; i <= end; i++ {
		items = append(items, item(i))
	}
	if end < pages-1 {
		if end == pages-2 {
			items = append(items, item(pages-1))
		} else {
			items = append(items, PageItem{Ellipsis: true})
		}
	}
	items = append(items, item(pages))
	return items
}

// parsePageParam reads and clamps a page number for param. The legacy
// parsePage wrapper in account.go delegates to the same limits for "page".
func parsePageParam(r *http.Request, param string) int {
	p, _ := strconv.Atoi(r.URL.Query().Get(param))
	if p < 1 {
		p = 1
	}
	if p > maxPage {
		p = maxPage
	}
	return p
}

// pageURL builds a URL for the default "page" query parameter.
func pageURL(r *http.Request, page int) string {
	return pageURLParam(r, "page", page)
}

// pageURLParam builds a URL that keeps every other query parameter and sets
// param to page. The fragment is intentionally not preserved.
func pageURLParam(r *http.Request, param string, page int) string {
	q := r.URL.Query()
	q.Set(param, strconv.Itoa(page))
	return r.URL.Path + "?" + q.Encode()
}
