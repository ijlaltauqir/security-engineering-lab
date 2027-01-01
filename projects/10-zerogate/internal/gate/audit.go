package gate

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/audit"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/config"
)

// careEvery is how long a new line can wait until it is really on the disk. Before, it is only in the memory of the
// computer, and lost if somebody pulls the plug.
const careEvery = time.Second

// openAudit makes that each line of the log also goes into the audit log.
func (g *Gate) openAudit(settings config.Audit) error {
	file, err := audit.Open(settings.Log, settings.State)
	if err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	g.audit = file
	g.auditLines = slog.NewJSONHandler(file, nil)
	g.log = slog.New(slog.NewMultiHandler(g.auditLines, g.log.Handler()))
	return nil
}

// careForAudit looks after the files of the audit log until ctx is over.
func (g *Gate) careForAudit(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(careEvery):
			if g.audit.Care() {
				// Good if it was logrotate. But an attacker does this too, and here it is also on the standard output.
				g.log.Warn("audit", "problem", "somebody has moved or deleted the audit log, so this is a new file")
			}
		}
	}
}

// announce writes into the audit log that a request may go on, and it does this before the upstream gets the request.
// The normal line comes at the end, and this is too late: maybe the disk is full then, or the request has stopped
// the gate. So if there is an error here, the request must not go on.
func (g *Gate) announce(r *http.Request, ex *exchange) error {
	if g.audit == nil {
		return nil
	}
	return writeLine(g.auditLines, "allowed", ex.fields(r)...)
}

// writeLine gives the error that slog.Logger would only ignore.
func writeLine(handler slog.Handler, message string, values ...any) error {
	record := slog.NewRecord(time.Now(), slog.LevelInfo, message, 0)
	record.Add(values...)
	return handler.Handle(context.Background(), record)
}

// refuseUnwritten answers when the audit log does not work.
func refuseUnwritten(w http.ResponseWriter, ex *exchange, err error) {
	ex.problem = "the audit log: " + err.Error()
	refuse(w, ex, http.StatusServiceUnavailable, "nobody can come in at the moment")
}

// Close writes the last line of the log. After it, the gate must not get any more requests.
func (g *Gate) Close() error {
	return errors.Join(writeLine(g.log.Handler(), "stop"), g.closeAudit())
}

func (g *Gate) closeAudit() error {
	if g.audit == nil {
		return nil
	}
	return g.audit.Close()
}
