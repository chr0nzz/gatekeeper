package notify

import "time"

func sendGeneric(url, event, title, userID, app, ip, detail string, local bool) error {
	payload := map[string]interface{}{
		"event":     event,
		"title":     title,
		"user_id":   userID,
		"app":       app,
		"ip":        ip,
		"detail":    detail,
		"timestamp": time.Now().Unix(),
		"source":    "gatekeeper",
	}
	return postJSON(client(local), url, payload)
}
