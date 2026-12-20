// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_stream_priority.cc in NaiveProxy v154.0.8037.49-5.

package core

import "github.com/metacubex/naiveproxy-go/internal/quiche/common"

const (
	MinimumUrgency     = 0
	MaximumUrgency     = 7
	DefaultUrgency     = 3
	DefaultIncremental = false
	urgencyKey         = "u"
	incrementalKey     = "i"
)

type HttpStreamPriority struct {
	Urgency     int32
	Incremental bool
}

func SerializePriorityFieldValue(priority HttpStreamPriority) string {
	var dictionary common.Dictionary
	if priority.Urgency != DefaultUrgency && priority.Urgency >= MinimumUrgency && priority.Urgency <= MaximumUrgency {
		*dictionary.Index(urgencyKey) = common.NewItemMember(int64(priority.Urgency), nil)
	}
	if priority.Incremental != DefaultIncremental {
		*dictionary.Index(incrementalKey) = common.NewItemMember(priority.Incremental, nil)
	}
	priorityFieldValue, ok := common.SerializeDictionary(dictionary)
	if !ok {
		return ""
	}
	return priorityFieldValue
}

func ParsePriorityFieldValue(priorityFieldValue string) (HttpStreamPriority, bool) {
	parsedDictionary, ok := common.ParseDictionary(priorityFieldValue)
	if !ok {
		return HttpStreamPriority{}, false
	}
	urgency := uint8(DefaultUrgency)
	incremental := DefaultIncremental
	for _, entry := range parsedDictionary {
		name, value := entry.Key, entry.Value
		item, _, ok := value.GetWithParamsIfItem()
		if !ok {
			continue
		}
		if name == urgencyKey {
			parsedUrgency, ok := item.(int64)
			if ok && parsedUrgency >= MinimumUrgency && parsedUrgency <= MaximumUrgency {
				urgency = uint8(parsedUrgency)
			}
		} else if name == incrementalKey {
			if parsedIncremental, ok := item.(bool); ok {
				incremental = parsedIncremental
			}
		}
	}
	return HttpStreamPriority{int32(urgency), incremental}, true
}
