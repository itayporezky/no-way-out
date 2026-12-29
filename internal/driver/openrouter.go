package driver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/openai/openai-go/v4"
	"github.com/openai/openai-go/v4/option"
)

const (
	openRouter = "https://openrouter.ai/api/v1"

	// The list of models has the price of the cheapest host. Others have the same model for
	// more, and are needed when that one is down. So a host may cost this many times the
	// price in the list, and the worst case of a request counts with that.
	mostTimesPrice = 3

	mostTries    = 3 // for one answer
	usualWait    = 5 * time.Second
	longestWait  = time.Minute     // what OpenRouter may ask for. Longer than that is an error
	answerTime   = 5 * time.Minute // for one try
	mostListSize = 20 << 20        // bytes of the list of models, which has about 1 MB
	mostAnswer   = 20 << 20        // bytes of one answer, which has some hundred KB at most
)

// API is the connection to OpenRouter, or to something that stands in for it.
type API struct {
	base    string
	key     string // "" for a stand-in
	web     *http.Client
	chat    openai.ChatCompletionService
	StandIn bool
}

// Connect goes to OpenRouter, or to the address in OPENAI_BASE_URL, which is the SDK's own
// setting for that. Only OpenRouter gets the key. Everything else counts as a stand-in. key is
// what TakeKey returned, and without one it is read from envFile.
func Connect(key, envFile string) (*API, error) {
	base := strings.TrimSuffix(os.Getenv("OPENAI_BASE_URL"), "/")
	if base != "" && base != openRouter {
		return newAPI(base, "", http.DefaultClient), nil
	}
	key, err := readKey(key, envFile)
	if err != nil {
		return nil, err
	}
	return newAPI(openRouter, key, http.DefaultClient), nil
}

func newAPI(base, key string, web *http.Client) *API {
	options := []option.RequestOption{
		option.WithBaseURL(base), option.WithHTTPClient(web),
		option.WithMaxRetries(0), // ask does that, because every try can cost money
		// The SDK reads all of an answer into memory, however long the model's host makes it
		option.WithMiddleware(func(r *http.Request, next option.MiddlewareNext) (*http.Response, error) {
			response, err := next(r)
			if err == nil {
				response.Body = http.MaxBytesReader(nil, response.Body, mostAnswer)
			}
			return response, err
		}),
	}
	if key == "" {
		options = append(options, option.WithAPIKey("no-key"), option.WithUnsafeAllowHTTP())
	} else {
		options = append(options, option.WithAPIKey(key))
	}
	// Not openai.NewClient: that also sends what it finds in other OPENAI_ variables, such as
	// the name of an organization
	return &API{base: base, key: key, web: web, chat: openai.NewChatCompletionService(options...), StandIn: key == ""}
}

// Model is one entry of OpenRouter's list, with its price at the start of the run.
type Model struct {
	Name    string
	pricing pricing
}

type pricing struct {
	rates
	Overrides []rates `json:"overrides"` // for long prompts, or at some hours of the day
}

// rates are US dollars for one token. The list has them as text.
type rates struct {
	Prompt     float64 `json:"prompt,string"`
	CacheWrite float64 `json:"input_cache_write,string"` // in place of Prompt, at some hosts
	Completion float64 `json:"completion,string"`        // with all reasoning
	Request    float64 `json:"request,string"`           // on top, for each request
	From       int64   `json:"min_prompt_tokens"`        // only prompts with so many tokens
}

// highest returns the highest price that a prompt with so many tokens can have in the list.
func (p pricing) highest(prompt int64) rates {
	most := p.rates
	for _, other := range p.Overrides {
		if prompt >= other.From {
			most.Prompt = max(most.Prompt, other.Prompt)
			most.CacheWrite = max(most.CacheWrite, other.CacheWrite)
			most.Completion = max(most.Completion, other.Completion)
			most.Request = max(most.Request, other.Request)
		}
	}
	return most
}

// worst is the most that one request can cost.
func (r rates) worst(prompt int64) float64 {
	return mostTimesPrice * (float64(prompt)*max(r.Prompt, r.CacheWrite) + mostTokens*r.Completion + r.Request)
}

// Model looks a model up in the public list. No other place in the code knows any model.
func (a *API) Model(ctx context.Context, name string) (Model, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, a.base+"/models", nil) // needs no key
	if err != nil {
		return Model{}, err
	}
	response, err := a.web.Do(request)
	if err != nil {
		return Model{}, fmt.Errorf("get the list of models: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return Model{}, fmt.Errorf("get the list of models: %s", response.Status)
	}
	var list struct {
		Data []struct {
			ID      string          `json:"id"`
			Pricing json.RawMessage `json:"pricing"` // read only for our model
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, mostListSize)).Decode(&list); err != nil {
		return Model{}, fmt.Errorf("read the list of models: %w", err)
	}
	for _, entry := range list.Data {
		if entry.ID != name {
			continue
		}
		model := Model{Name: name}
		if err := json.Unmarshal(entry.Pricing, &model.pricing); err != nil {
			return Model{}, fmt.Errorf("read the price of %s: %w", name, err)
		}
		// -1 means that it depends on which model answers in the end
		if model.pricing.Prompt < 0 || model.pricing.Completion < 0 {
			return Model{}, fmt.Errorf("%s has no fixed price, so no limit in dollars would hold", name)
		}
		return model, nil
	}
	return Model{}, fmt.Errorf("OpenRouter has no model %q, see https://openrouter.ai/models", name)
}

// answer is what the SDK reads from one answer, and next to it what only OpenRouter sends.
type answer struct {
	sdk  *openai.ChatCompletion
	more extras
}

type extras struct {
	Provider string `json:"provider"` // the host that really answered
	Usage    struct {
		Cost *float64 `json:"cost"` // US dollars
	} `json:"usage"`
	Error   *apiError `json:"error"`
	Choices []struct {
		Error   *apiError `json:"error"`
		Message struct {
			Reasoning string `json:"reasoning"` // to show it
			// The same in a form that must be sent back as it is
			ReasoningDetails json.RawMessage `json:"reasoning_details"`
		} `json:"message"`
	} `json:"choices"`
}

// apiError is described in https://openrouter.ai/docs/api_reference/errors-and-debugging.
type apiError struct {
	Code     int    `json:"code"`
	Message  string `json:"message"`
	Metadata struct {
		Type        string   `json:"error_type"`
		LimitSource string   `json:"limit_source"`
		Reasons     []string `json:"reasons"` // of a filter that did not let the prompt through
	} `json:"metadata"`
}

// problem is a request without a usable answer.
type problem struct {
	text string
	wait time.Duration // before the next try. 0 means that another try would not help
}

func (p *problem) Error() string { return p.text }

// explain says in our words what went wrong. header is nil if the error came with status 200.
func (e apiError) explain(header http.Header) error {
	wait, asked := usualWait, false
	if seconds, err := strconv.Atoi(header.Get("Retry-After")); err == nil && seconds > 0 {
		wait, asked = time.Duration(seconds)*time.Second, true
	}
	if wait > longestWait {
		wait = 0
	}
	source := e.Metadata.LimitSource
	var text string
	switch {
	case e.Metadata.Type == "refusal" || e.Metadata.Type == "content_policy_violation" || len(e.Metadata.Reasons) > 0:
		// Reported as it is. We do not ask again with other words
		return End{Refused, strings.TrimSpace(e.Message + " " + strings.Join(e.Metadata.Reasons, ", "))}
	case e.Code == http.StatusUnauthorized:
		text, wait = "OpenRouter does not know this key", 0
	case source == "openrouter_key_limit":
		text, wait = "the key's own spending limit is used up, see https://openrouter.ai/settings/keys", 0
	case e.Code == http.StatusPaymentRequired && asked: // earlier requests are not settled yet
		text = "OpenRouter waits for the bill of earlier requests"
	case e.Code == http.StatusPaymentRequired:
		text, wait = "there is not enough credit left at OpenRouter, see https://openrouter.ai/settings/credits", 0
	case e.Code == http.StatusForbidden:
		text, wait = "OpenRouter does not allow this request", 0
	case e.Code == http.StatusTooManyRequests:
		text = "too many requests, says OpenRouter or the model's host"
	case e.Code == http.StatusRequestTimeout || e.Code >= http.StatusInternalServerError:
		text = "the model's host does not answer"
	default:
		text, wait = "OpenRouter refuses the request", 0
	}
	return &problem{fmt.Sprintf("%s (%d: %s)", text, e.Code, e.Message), wait}
}

// ask sends the conversation, and tries again if that can help.
func (d *Driver) ask(ctx context.Context) (*answer, error) {
	for try := 1; ; try++ {
		answer, err := d.send(ctx)
		if ctx.Err() != nil {
			return nil, context.Cause(ctx) // it failed because we stopped it
		}
		var why *problem
		if err == nil || !errors.As(err, &why) || why.wait == 0 || try == mostTries {
			return answer, err
		}
		d.say("waiting", fmt.Sprintf("%s for the next try: %s", why.wait, why.text), 2)
		select {
		case <-time.After(why.wait):
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		}
	}
}

// send makes one request, if there is enough money left for its worst case.
func (d *Driver) send(ctx context.Context) (*answer, error) {
	prompt := d.known + int64(d.added)
	prices := d.Model.pricing.highest(prompt)
	worst := prices.worst(prompt)
	if limit := d.Lab.AI.MaxCostUSD; d.spent+worst > limit {
		return nil, End{Limit, fmt.Sprintf("$%.4f are spent, and the next request could cost up to $%.4f, which is over $%.2f together",
			d.spent, worst, limit)}
	}
	d.request.SetExtraFields(map[string]any{
		"provider": map[string]any{
			"require_parameters": true,    // no host that ignores the tool or max_tokens
			"sort":               "price", // the cheapest first
			"max_price": map[string]float64{ // US dollars, for a million tokens and for one request
				"prompt": mostTimesPrice * prices.Prompt * 1e6, "completion": mostTimesPrice * prices.Completion * 1e6,
				"request": mostTimesPrice * prices.Request},
		},
		// Keeps the conversation at one host, which then reads the old part from its cache for less
		"session_id": d.session,
		// An account can switch on a web search for all its requests. The AI has no internet
		"plugins": []map[string]any{{"id": "web", "enabled": false}},
	})
	ctx, cancel := context.WithTimeout(ctx, answerTime)
	defer cancel()
	completion, err := d.API.chat.New(ctx, d.request)

	var refused *openai.Error
	if errors.As(err, &refused) {
		// OpenRouter refused it before a host has started, so this costs nothing. But after these
		// a host may have worked, and OpenRouter does not promise that this is free. 503 means
		// that there was no host
		if code := refused.StatusCode; code == http.StatusRequestTimeout || code >= 500 && code != http.StatusServiceUnavailable {
			d.spend(worst, true)
		}
		var why apiError
		_ = json.Unmarshal([]byte(refused.RawJSON()), &why) // without a reason, the status must do
		why.Code = refused.StatusCode
		return nil, why.explain(refused.Response.Header)
	}
	if err != nil {
		// Nobody tells us if the answer was made and must be paid, so it counts as paid
		d.spend(worst, true)
		return nil, &problem{"the connection to the model broke: " + err.Error(), usualWait}
	}
	var more extras
	if err := json.Unmarshal([]byte(completion.RawJSON()), &more); err != nil {
		d.spend(worst, true)
		return nil, fmt.Errorf("read the answer: %w", err)
	}
	if cost := more.Usage.Cost; cost != nil && *cost >= 0 {
		d.spend(*cost, false)
	} else {
		d.spend(worst, true)
	}
	// A host that fails after it has started comes with status 200
	switch {
	case more.Error != nil:
		return nil, more.Error.explain(nil)
	case len(more.Choices) == 0:
		return nil, &problem{"the answer has nothing in it", usualWait}
	case more.Choices[0].Error != nil:
		return nil, more.Choices[0].Error.explain(nil)
	}
	return &answer{completion, more}, nil
}

// spend counts money. guessed means that nobody told us the real cost.
func (d *Driver) spend(dollars float64, guessed bool) {
	d.spent += dollars
	if guessed {
		d.guessed += dollars
	}
}
