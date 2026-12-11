package events

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-network-policy-agent/pkg/aws/services"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
)

type failingLogStreamClient struct {
	services.CloudWatchLogs
	createCalls int
	putCalls    int
}

func (c *failingLogStreamClient) CreateLogStream(context.Context, *cloudwatchlogs.CreateLogStreamInput, ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.CreateLogStreamOutput, error) {
	c.createCalls++
	return nil, errors.New("access denied")
}

func (c *failingLogStreamClient) PutLogEvents(context.Context, *cloudwatchlogs.PutLogEventsInput, ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.PutLogEventsOutput, error) {
	c.putCalls++
	return &cloudwatchlogs.PutLogEventsOutput{}, nil
}

func TestPublishDataToCloudwatchRetriesFailedLogStream(t *testing.T) {
	oldClient, oldStream, oldToken := cwl, logStreamName, sequenceToken
	t.Cleanup(func() { cwl, logStreamName, sequenceToken = oldClient, oldStream, oldToken })
	client := &failingLogStreamClient{}
	cwl, logStreamName, sequenceToken = client, "", ""

	for i := 1; i <= 2; i++ {
		publishDataToCloudwatch(context.Background(), "policy event")
		if client.createCalls != i {
			t.Fatalf("CreateLogStream calls = %d, want %d", client.createCalls, i)
		}
		if client.putCalls != 0 {
			t.Fatalf("PutLogEvents called %d times after failed stream creation", client.putCalls)
		}
		if sequenceToken != "" {
			t.Fatalf("sequence token = %q after failed stream creation", sequenceToken)
		}
	}
}

type recordingClient struct {
	services.CloudWatchLogs
	created   []string
	putNames  []string
	putTokens []*string
	failPuts  int
	token     *string
}

func (c *recordingClient) CreateLogStream(_ context.Context, in *cloudwatchlogs.CreateLogStreamInput, _ ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.CreateLogStreamOutput, error) {
	c.created = append(c.created, *in.LogStreamName)
	return &cloudwatchlogs.CreateLogStreamOutput{}, nil
}

func (c *recordingClient) PutLogEvents(_ context.Context, in *cloudwatchlogs.PutLogEventsInput, _ ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.PutLogEventsOutput, error) {
	c.putNames = append(c.putNames, aws.ToString(in.LogStreamName))
	c.putTokens = append(c.putTokens, in.SequenceToken)
	if c.failPuts > 0 {
		c.failPuts--
		return nil, errors.New("throttled")
	}
	return &cloudwatchlogs.PutLogEventsOutput{NextSequenceToken: c.token}, nil
}

func setCWState(t *testing.T, c services.CloudWatchLogs) {
	t.Helper()
	oldClient, oldStream, oldToken, oldReady := cwl, logStreamName, sequenceToken, logStreamReady
	t.Cleanup(func() { cwl, logStreamName, sequenceToken, logStreamReady = oldClient, oldStream, oldToken, oldReady })
	cwl, logStreamName, sequenceToken, logStreamReady = c, "", "", false
}

func TestPublishFirstEventUsesCreatedStream(t *testing.T) {
	c := &recordingClient{token: aws.String("t1")}
	setCWState(t, c)
	publishDataToCloudwatch(context.Background(), "e1")
	if len(c.created) != 1 {
		t.Fatalf("CreateLogStream calls = %d, want 1", len(c.created))
	}
	if len(c.putNames) != 1 || c.putNames[0] == "" || c.putNames[0] != c.created[0] {
		t.Fatalf("put stream names = %v, created = %v", c.putNames, c.created)
	}
}

func TestPublishManyEventsShareOneStream(t *testing.T) {
	c := &recordingClient{token: aws.String("t1")}
	setCWState(t, c)
	for i := 0; i < 3; i++ {
		publishDataToCloudwatch(context.Background(), "e")
	}
	if len(c.created) != 1 || len(c.putNames) != 3 {
		t.Fatalf("created = %v, puts = %v", c.created, c.putNames)
	}
	for _, n := range c.putNames {
		if n != c.created[0] {
			t.Fatalf("put stream names = %v, created = %v", c.putNames, c.created)
		}
	}
}

func TestPublishFailedPutReusesStream(t *testing.T) {
	c := &recordingClient{token: aws.String("t1"), failPuts: 1}
	setCWState(t, c)
	publishDataToCloudwatch(context.Background(), "e1")
	publishDataToCloudwatch(context.Background(), "e2")
	if len(c.created) != 1 {
		t.Fatalf("CreateLogStream calls = %d, want 1", len(c.created))
	}
	if len(c.putNames) != 2 || c.putNames[0] != c.putNames[1] || c.putNames[0] == "" {
		t.Fatalf("put stream names = %v", c.putNames)
	}
}

func TestPublishWithoutSequenceTokenKeepsOneStream(t *testing.T) {
	c := &recordingClient{}
	setCWState(t, c)
	for i := 0; i < 4; i++ {
		publishDataToCloudwatch(context.Background(), "e")
	}
	if len(c.created) != 1 {
		t.Fatalf("CreateLogStream calls = %d, want 1", len(c.created))
	}
	for i, n := range c.putNames {
		if n != c.created[0] {
			t.Fatalf("put %d stream = %q, want %q", i, n, c.created[0])
		}
		if c.putTokens[i] != nil {
			t.Fatalf("put %d carried a sequence token", i)
		}
	}
}

func TestPublishFailedCreateLeavesStreamNameEmpty(t *testing.T) {
	c := &failingLogStreamClient{}
	setCWState(t, c)
	publishDataToCloudwatch(context.Background(), "e")
	if logStreamName != "" || logStreamReady {
		t.Fatalf("stream name = %q, ready = %v after failed create", logStreamName, logStreamReady)
	}
	publishDataToCloudwatch(context.Background(), "e")
	if c.createCalls != 2 || c.putCalls != 0 {
		t.Fatalf("create calls = %d, put calls = %d", c.createCalls, c.putCalls)
	}
}
