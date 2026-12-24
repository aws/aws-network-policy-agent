package controllers

import "context"

// Stage-2 controls for the controllers_test package.

func (r *PolicyEndpointsReconciler) DrainProgramming(ctx context.Context) error {
	return r.drainProgramming(ctx)
}

func (r *ClusterPolicyEndpointsReconciler) DrainProgramming(ctx context.Context) error {
	return r.drainProgramming(ctx)
}

func (r *PolicyEndpointsReconciler) ShutDownProgramming() { r.programQueue.ShutDown() }

func (r *ClusterPolicyEndpointsReconciler) ShutDownProgramming() { r.programQueue.ShutDown() }
