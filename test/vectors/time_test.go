package vectors

import "time"

func unix(s int64) time.Time { return time.Unix(s, 0) }

func seconds(s int64) time.Duration { return time.Duration(s) * time.Second }
