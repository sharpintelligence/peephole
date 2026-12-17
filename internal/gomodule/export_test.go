package gomodule

// LimitGraph lowers the number of go.mod files that are read.
func (c *Client) LimitGraph(limit int) *Client {
	c.maxGraph = limit
	return c
}
