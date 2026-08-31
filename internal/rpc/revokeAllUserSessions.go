package rpc

import (
	"context"

	authpb "github.com/touchmeangel/rox_proto/rox/auth/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (s *Server) RevokeAllUserSessions(ctx context.Context, req *authpb.RevokeAllUserSessionsRequest) (*authpb.RevokeAllUserSessionsResponse, error) {
	userID := req.GetUserId()
	keepSessionID := req.GetKeepSessionId()

	if userID == "" || keepSessionID == "" {
		return nil, status.Error(codes.InvalidArgument, "user_id and keepSessionID is required")
	}

	err := s.tokenManager.RevokeAllUserSessions(ctx, userID, keepSessionID)
	if err != nil {
		return nil, toStatus(err)
	}

	return &authpb.RevokeAllUserSessionsResponse{}, nil
}
