package base

import (
	"sync"
	"testing"
	"time"
)

func startTaskRunner() *SingleThreadTaskRunner {
	e := NewSingleThreadTaskExecutor()
	go e.Run()
	return e.TaskRunner()
}

func TestTaskRunnerDispatch(t *testing.T) {
	r := startTaskRunner()
	defer r.Close()
	var order []int
	done := make(chan struct{})
	r.PostTask(func() {
		r.PostTask(func() { order = append(order, 2); r.PostTask(func() { order = append(order, 4); close(done) }) })
		r.PostTask(func() { order = append(order, 3) })
		order = append(order, 1)
	})
	<-done
	for i, n := range order {
		if i+1 != n {
			t.Fatal(order)
		}
	}
	if len(order) != 4 {
		t.Fatal(order)
	}
}

func TestTaskRunnerShutdown(t *testing.T) {
	r := startTaskRunner()
	entered, release := make(chan struct{}), make(chan struct{})
	r.PostTask(func() { close(entered); <-release })
	<-entered
	var fired, drained bool
	timer := r.PostCancelableDelayedTask(func() { fired = true }, 0)
	r.PostTask(func() { drained = true })
	timer.CancelTask()
	r.Stop()
	close(release)
	r.Close()
	if fired || !drained || r.Call(func() {}) {
		t.Fatal(fired, drained)
	}
}

func TestTaskRunnerIndependentClients(t *testing.T) {
	a, b := startTaskRunner(), startTaskRunner()
	defer a.Close()
	defer b.Close()
	release := make(chan struct{})
	defer close(release)
	a.PostTask(func() { <-release })
	done := make(chan struct{})
	b.PostDelayedTask(func() { close(done) }, 0)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("another sequence stalled the timer")
	}
}

func TestTaskRunnerConcurrentPosts(t *testing.T) {
	r := startTaskRunner()
	defer r.Close()
	const producers, tasks = 8, 100
	var seen [producers]int
	var workers sync.WaitGroup
	for i := range seen {
		i := i
		workers.Add(1)
		go func() {
			defer workers.Done()
			for n := 0; n < tasks; n++ {
				n := n
				r.PostTask(func() {
					if seen[i] != n {
						t.Errorf("producer %d: saw %d before %d", i, n, seen[i])
					}
					seen[i]++
				})
			}
		}()
	}
	workers.Wait()
	r.Call(func() {})
	for i, n := range seen {
		if n != tasks {
			t.Fatalf("producer %d: ran %d of %d", i, n, tasks)
		}
	}
}

func TestMessagePumpEarlierWakeUp(t *testing.T) {
	r := startTaskRunner()
	defer r.Close()
	fired := make(chan struct{})
	var later *DelayedTaskHandle
	r.Call(func() {
		later = r.PostCancelableDelayedTask(func() { t.Error("late timer ran") }, time.Hour)
	})
	r.PostTask(func() {
		r.PostDelayedTask(func() { close(fired) }, time.Millisecond)
	})
	select {
	case <-fired:
	case <-time.After(2 * time.Second):
		t.Fatal("earlier timer did not wake the pump")
	}
	r.Stop()
	if later.IsValid() {
		t.Fatal("shutdown retained a delayed task")
	}
}
