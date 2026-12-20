package spdy

import (
	"reflect"
	"testing"
)

func TestReadQueueBufferCallbacks(t *testing.T) {
	var queue ReadQueue
	type event struct {
		data   string
		size   int
		source ConsumeSource
	}
	var got []event
	enqueue := func(data string) {
		buffer := NewBuffer([]byte(data))
		buffer.AddConsumeCallback(func(n int, source ConsumeSource) {
			got = append(got, event{data, n, source})
			if source == Consume {
				// The current pass must not visit a newly installed callback.
				buffer.AddConsumeCallback(func(n int, source ConsumeSource) {
					got = append(got, event{"extra", n, source})
				})
			}
		})
		queue.Enqueue(buffer)
	}
	enqueue("ab")
	enqueue("c")
	enqueue("def")
	enqueue("gh")
	var out [4]byte
	if queue.Dequeue(out[:]) != 4 || string(out[:]) != "abcd" || queue.TotalSize() != 4 {
		t.Fatal(queue)
	}
	queue.Clear()
	want := []event{
		{"def", 1, Consume}, {"c", 1, Discard}, {"ab", 2, Discard},
		{"def", 2, Discard}, {"extra", 2, Discard}, {"gh", 2, Discard},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("callbacks %#v, want %#v", got, want)
	}
}

func TestReadBufferCallbackCanClearQueue(t *testing.T) {
	var queue ReadQueue
	first, second := NewBuffer([]byte("x")), NewBuffer([]byte("yz"))
	queue.Enqueue(first)
	queue.Enqueue(second)
	var callbacks []int
	first.AddConsumeCallback(func(n int, _ ConsumeSource) {
		callbacks = append(callbacks, n)
	})
	second.AddConsumeCallback(func(n int, source ConsumeSource) {
		callbacks = append(callbacks, n)
		if source == Consume {
			queue.Clear()
		}
	})
	if queue.Dequeue(make([]byte, 2)) != 2 || queue.TotalSize() != 0 || !queue.IsEmpty() {
		t.Fatal("reentrant clear failed")
	}
	if !reflect.DeepEqual(callbacks, []int{1, 1, 1}) {
		t.Fatalf("callbacks %v", callbacks)
	}
}

func TestReadQueueLifetimes(t *testing.T) {
	src := []byte("abc")
	b := NewBuffer(src)
	src[1] = 'x'
	b.Consume(1)
	writeView := b.GetIOBufferForRemainingData()
	var q ReadQueue
	var atDiscard int
	b.AddConsumeCallback(func(n int, source ConsumeSource) {
		if n != 2 || source != Discard {
			t.Fatalf("last callback %d %d", n, source)
		}
		atDiscard = q.TotalSize()
	})
	q.Enqueue(b)
	q.Clear()
	if atDiscard != 2 || q.TotalSize() != 0 || !q.IsEmpty() || string(writeView) != "bc" {
		t.Fatalf("queue size before %d after %d, view %q", atDiscard, q.TotalSize(), writeView)
	}
}

func TestReadQueueCallbacksMayRefillQueue(t *testing.T) {
	var q ReadQueue
	for _, c := range []byte("abcdef") {
		value := c
		b := NewBuffer([]byte{value})
		b.AddConsumeCallback(func(n int, source ConsumeSource) {
			if source != Discard || n != 1 {
				t.Fatalf("discard: size %d source %d", n, source)
			}
			q.Enqueue(NewBuffer([]byte{value}))
		})
		q.Enqueue(b)
	}
	last := NewBuffer([]byte("gh"))
	last.AddConsumeCallback(func(n int, source ConsumeSource) {
		if source == Consume {
			if q.TotalSize() != 1 {
				t.Fatalf("remaining size during callback = %d", q.TotalSize())
			}
			q.Enqueue(NewBuffer([]byte("!")))
		}
	})
	q.Enqueue(last)
	out := make([]byte, 8)
	if n := q.Dequeue(out[:7]); n != 7 || string(out[:n]) != "abcdefg" {
		t.Fatalf("first dequeue: %q", out[:n])
	}
	if n := q.Dequeue(out); n != 8 || string(out[:n]) != "h!fedcba" || !q.IsEmpty() {
		t.Fatalf("second dequeue: %q", out[:n])
	}
}
