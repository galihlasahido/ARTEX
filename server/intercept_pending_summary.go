package server

import "net/http"

func (s *Server) interceptTaskPendingSummary(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID := r.PathValue("taskID")
	if !s.requestTaskScope(r).allowsTask(taskID) {
		writeErr(w, http.StatusForbidden, "you do not have access to this task")
		return
	}
	summary, err := pg.TaskInterceptPendingSummary(r.Context(), taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, summary)
}
