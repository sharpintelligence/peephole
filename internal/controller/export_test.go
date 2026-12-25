package controller

import "context"

// ProposeWaiting works off the fixes that wait and returns.
func (c *Controller) ProposeWaiting(ctx context.Context) { c.proposeWaiting(ctx) }

// ProposeQueued is the worker that Run starts beside the polls.
func (c *Controller) ProposeQueued(ctx context.Context) { c.proposeQueued(ctx) }

// LeaseReserve is how much longer than the interval a repository's lease lasts.
const LeaseReserve = leaseReserve
