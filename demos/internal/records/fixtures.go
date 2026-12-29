package records

// Order models a realistic B2B hardware/procurement order structured for UI
// tables, cards, line-item receipts and fulfillment timelines.
type Order struct {
	OrderID             string              `json:"orderID"`
	OrderNumber         string              `json:"orderNumber"`
	Title               string              `json:"title"`
	Status              string              `json:"status"`
	StatusLabel         string              `json:"statusLabel"`
	PaymentStatus       string              `json:"paymentStatus"`
	Priority            string              `json:"priority"`
	Currency            string              `json:"currency"`
	ItemCount           int                 `json:"itemCount"`
	Subtotal            float64             `json:"subtotal"`
	ShippingFee         float64             `json:"shippingFee"`
	Tax                 float64             `json:"tax"`
	Total               float64             `json:"total"`
	CreatedAt           string              `json:"createdAt"`
	UpdatedAt           string              `json:"updatedAt"`
	EstimatedDeliveryAt string              `json:"estimatedDeliveryAt"`
	Customer            OrderCustomer       `json:"customer"`
	Shipping            OrderShipping       `json:"shipping"`
	Items               []OrderItem         `json:"items"`
	Timeline            []OrderTimelineStep `json:"timeline"`
	Tags                []string            `json:"tags"`
}

type OrderCustomer struct {
	Name       string `json:"name"`
	Department string `json:"department"`
	CostCenter string `json:"costCenter"`
	Location   string `json:"location"`
}

type OrderShipping struct {
	Method         string `json:"method"`
	Carrier        string `json:"carrier"`
	TrackingNumber string `json:"trackingNumber"`
	Recipient      string `json:"recipient"`
	AddressLine1   string `json:"addressLine1"`
	City           string `json:"city"`
	Region         string `json:"region"`
	PostalCode     string `json:"postalCode"`
	Country        string `json:"country"`
}

type OrderItem struct {
	SKU       string  `json:"sku"`
	Name      string  `json:"name"`
	Category  string  `json:"category"`
	Quantity  int     `json:"quantity"`
	UnitPrice float64 `json:"unitPrice"`
	LineTotal float64 `json:"lineTotal"`
	Status    string  `json:"status"`
}

type OrderTimelineStep struct {
	Step        string `json:"step"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Timestamp   string `json:"timestamp"`
	State       string `json:"state"`
}

// Ticket models a realistic enterprise support ticket structured for UI queue
// tables, status/priority badges, SLA indicators, checklists and comment threads.
type Ticket struct {
	TicketID      string                `json:"ticketID"`
	TicketNumber  string                `json:"ticketNumber"`
	Subject       string                `json:"subject"`
	Summary       string                `json:"summary"`
	Status        string                `json:"status"`
	StatusLabel   string                `json:"statusLabel"`
	Priority      string                `json:"priority"`
	Severity      string                `json:"severity"`
	Category      string                `json:"category"`
	Service       string                `json:"service"`
	Environment   string                `json:"environment"`
	CreatedAt     string                `json:"createdAt"`
	UpdatedAt     string                `json:"updatedAt"`
	Requester     TicketPerson          `json:"requester"`
	Assignee      TicketAssignee        `json:"assignee"`
	SLA           TicketSLA             `json:"sla"`
	AffectedAsset TicketAsset           `json:"affectedAsset"`
	Checklist     []TicketChecklistItem `json:"checklist"`
	Comments      []TicketComment       `json:"comments"`
	Tags          []string              `json:"tags"`
}

type TicketPerson struct {
	Name       string `json:"name"`
	Department string `json:"department"`
	Location   string `json:"location"`
}

type TicketAssignee struct {
	Name  string `json:"name"`
	Team  string `json:"team"`
	Queue string `json:"queue"`
}

type TicketSLA struct {
	Policy           string `json:"policy"`
	FirstResponseAt  string `json:"firstResponseAt"`
	ResolveBy        string `json:"resolveBy"`
	Breached         bool   `json:"breached"`
	RemainingMinutes int    `json:"remainingMinutes"`
}

type TicketAsset struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Region string `json:"region"`
}

type TicketChecklistItem struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Done  bool   `json:"done"`
}

type TicketComment struct {
	CommentID string `json:"commentID"`
	Author    string `json:"author"`
	Role      string `json:"authorRole"`
	CreatedAt string `json:"createdAt"`
	Body      string `json:"body"`
}

func digitVariant(id string, n int) (int, string) {
	sum := 0
	digits := ""
	for i := 0; i < len(id); i++ {
		if id[i] >= '0' && id[i] <= '9' {
			sum += int(id[i] - '0')
			digits += string(id[i])
		}
	}
	suffix := digits
	if len(suffix) > 4 {
		suffix = suffix[len(suffix)-4:]
	}
	for len(suffix) < 4 {
		suffix = "0" + suffix
	}
	return sum % n, suffix
}

// BuildOrder returns a complete, deterministic Order payload for fixed demo IDs
// ("42", "77") as well as 18-digit autoDemoRecords IDs.
func BuildOrder(id string) any {
	switch id {
	case "42":
		return Order{
			OrderID:             "42",
			OrderNumber:         "ORD-2026-0042",
			Title:               "Developer Workstation & Thunderbolt Dock Bundle",
			Status:              "in_transit",
			StatusLabel:         "In Transit",
			PaymentStatus:       "paid",
			Priority:            "expedited",
			Currency:            "USD",
			ItemCount:           4,
			Subtotal:            2687.00,
			ShippingFee:         0,
			Tax:                 214.96,
			Total:               2901.96,
			CreatedAt:           "2026-12-26T09:15:00Z",
			UpdatedAt:           "2026-12-28T14:30:00Z",
			EstimatedDeliveryAt: "2026-12-30T18:00:00Z",
			Customer: OrderCustomer{
				Name:       "Alex Rivera",
				Department: "Platform Engineering",
				CostCenter: "CC-4102",
				Location:   "Seattle, WA",
			},
			Shipping: OrderShipping{
				Method:         "Express Air",
				Carrier:        "DHL Express",
				TrackingNumber: "DHL-8849201742",
				Recipient:      "Alex Rivera",
				AddressLine1:   "400 Pine St, Suite 900",
				City:           "Seattle",
				Region:         "WA",
				PostalCode:     "98101",
				Country:        "US",
			},
			Items: []OrderItem{
				{SKU: "HW-LAP-M4P14", Name: "14-inch Pro Developer Laptop (36GB / 1TB)", Category: "Laptops", Quantity: 1, UnitPrice: 2199.00, LineTotal: 2199.00, Status: "shipped"},
				{SKU: "ACC-DOCK-TB4", Name: "Thunderbolt 4 Enterprise Dock", Category: "Docking Stations", Quantity: 2, UnitPrice: 199.00, LineTotal: 398.00, Status: "shipped"},
				{SKU: "ACC-KEY-ERG80", Name: "Low-Profile Tactile Mechanical Keyboard", Category: "Peripherals", Quantity: 1, UnitPrice: 90.00, LineTotal: 90.00, Status: "shipped"},
			},
			Timeline: []OrderTimelineStep{
				{Step: "placed", Title: "Order Placed", Description: "Submitted under Platform Engineering cost center CC-4102.", Timestamp: "2026-12-26T09:15:00Z", State: "completed"},
				{Step: "approved", Title: "Procurement Approved", Description: "Hardware allocation verified and released to fulfillment.", Timestamp: "2026-12-26T10:05:00Z", State: "completed"},
				{Step: "shipped", Title: "In Transit with Carrier", Description: "Departed regional distribution hub via DHL Express.", Timestamp: "2026-12-28T14:30:00Z", State: "current"},
				{Step: "delivered", Title: "Scheduled Delivery", Description: "Signature required at Seattle reception desk.", Timestamp: "2026-12-30T18:00:00Z", State: "upcoming"},
			},
			Tags: []string{"hardware", "engineering", "expedited"},
		}
	case "77":
		return Order{
			OrderID:             "77",
			OrderNumber:         "ORD-2026-0077",
			Title:               "Support Desk Dual-Monitor & ANC Headset Kit",
			Status:              "delivered",
			StatusLabel:         "Delivered",
			PaymentStatus:       "paid",
			Priority:            "standard",
			Currency:            "USD",
			ItemCount:           3,
			Subtotal:            1147.00,
			ShippingFee:         25.00,
			Tax:                 93.76,
			Total:               1265.76,
			CreatedAt:           "2026-12-21T11:40:00Z",
			UpdatedAt:           "2026-12-24T16:12:00Z",
			EstimatedDeliveryAt: "2026-12-24T18:00:00Z",
			Customer: OrderCustomer{
				Name:       "Samira Patel",
				Department: "Customer Operations",
				CostCenter: "CC-2310",
				Location:   "Austin, TX",
			},
			Shipping: OrderShipping{
				Method:         "Ground Freight",
				Carrier:        "UPS Business",
				TrackingNumber: "1Z999AA10123456777",
				Recipient:      "Samira Patel",
				AddressLine1:   "500 W 2nd St, Floor 12",
				City:           "Austin",
				Region:         "TX",
				PostalCode:     "78701",
				Country:        "US",
			},
			Items: []OrderItem{
				{SKU: "MON-4K27-USB", Name: "27-inch 4K USB-C Ergonomic Monitor", Category: "Displays", Quantity: 2, UnitPrice: 429.00, LineTotal: 858.00, Status: "delivered"},
				{SKU: "AUD-ANC-PRO2", Name: "Wireless Dual-Mic ANC Support Headset", Category: "Audio", Quantity: 1, UnitPrice: 289.00, LineTotal: 289.00, Status: "delivered"},
			},
			Timeline: []OrderTimelineStep{
				{Step: "placed", Title: "Order Placed", Description: "Submitted under Customer Operations cost center CC-2310.", Timestamp: "2026-12-21T11:40:00Z", State: "completed"},
				{Step: "approved", Title: "Procurement Approved", Description: "Approved by regional workspace operations.", Timestamp: "2026-12-21T13:10:00Z", State: "completed"},
				{Step: "shipped", Title: "Dispatched via Carrier", Description: "Picked up by UPS Business from Dallas depot.", Timestamp: "2026-12-22T08:25:00Z", State: "completed"},
				{Step: "delivered", Title: "Delivered", Description: "Signed at Austin Floor 12 mailroom.", Timestamp: "2026-12-24T16:12:00Z", State: "completed"},
			},
			Tags: []string{"displays", "support-ops", "delivered"},
		}
	}

	idx, suffix := digitVariant(id, 3)
	templates := []Order{
		{
			OrderID:             id,
			OrderNumber:         "ORD-2026-" + suffix,
			Title:               "Cloud Security Hardware Key & Ultrawide Display Kit",
			Status:              "processing",
			StatusLabel:         "Processing",
			PaymentStatus:       "paid",
			Priority:            "expedited",
			Currency:            "USD",
			ItemCount:           3,
			Subtotal:            1028.00,
			ShippingFee:         0,
			Tax:                 82.24,
			Total:               1110.24,
			CreatedAt:           "2026-12-28T07:30:00Z",
			UpdatedAt:           "2026-12-29T01:15:00Z",
			EstimatedDeliveryAt: "2026-12-31T17:00:00Z",
			Customer:            OrderCustomer{Name: "Enterprise Workspace Member", Department: "Cloud Infrastructure", CostCenter: "CC-5108", Location: "San Francisco, CA"},
			Shipping:            OrderShipping{Method: "Two-Day Air", Carrier: "FedEx Priority", TrackingNumber: "FDX-772104" + suffix, Recipient: "Workspace Hardware Desk", AddressLine1: "55 Market St, Suite 1400", City: "San Francisco", Region: "CA", PostalCode: "94105", Country: "US"},
			Items: []OrderItem{
				{SKU: "MON-UW34-PRO", Name: "34-inch Curved WQHD USB-C Hub Monitor", Category: "Displays", Quantity: 1, UnitPrice: 898.00, LineTotal: 898.00, Status: "allocated"},
				{SKU: "SEC-FIDO2-USB", Name: "FIDO2 Hardware Security Key (USB-C / NFC)", Category: "Security", Quantity: 2, UnitPrice: 65.00, LineTotal: 130.00, Status: "allocated"},
			},
			Timeline: []OrderTimelineStep{
				{Step: "placed", Title: "Order Placed", Description: "Submitted via Workspace Self-Service Catalog.", Timestamp: "2026-12-28T07:30:00Z", State: "completed"},
				{Step: "approved", Title: "Preparing Shipment", Description: "Serial numbers assigned and staged for FedEx pickup.", Timestamp: "2026-12-29T01:15:00Z", State: "current"},
				{Step: "shipped", Title: "Carrier Hand-off", Description: "Awaiting evening dispatch scan.", Timestamp: "2026-12-29T20:00:00Z", State: "upcoming"},
				{Step: "delivered", Title: "Estimated Delivery", Description: "Two-Day Air to San Francisco office.", Timestamp: "2026-12-31T17:00:00Z", State: "upcoming"},
			},
			Tags: []string{"security-keys", "displays", "cloud-infra"},
		},
		{
			OrderID:             id,
			OrderNumber:         "ORD-2026-" + suffix,
			Title:               "AI Engineering Local Test Workstation Refresh",
			Status:              "in_transit",
			StatusLabel:         "In Transit",
			PaymentStatus:       "paid",
			Priority:            "expedited",
			Currency:            "USD",
			ItemCount:           2,
			Subtotal:            3448.00,
			ShippingFee:         0,
			Tax:                 275.84,
			Total:               3723.84,
			CreatedAt:           "2026-12-27T10:00:00Z",
			UpdatedAt:           "2026-12-28T19:40:00Z",
			EstimatedDeliveryAt: "2026-12-30T16:00:00Z",
			Customer:            OrderCustomer{Name: "Enterprise Workspace Member", Department: "Applied AI Systems", CostCenter: "CC-6420", Location: "New York, NY"},
			Shipping:            OrderShipping{Method: "Express Air", Carrier: "DHL Express", TrackingNumber: "DHL-994012" + suffix, Recipient: "IT Receiving Desk", AddressLine1: "330 Hudson St, Floor 8", City: "New York", Region: "NY", PostalCode: "10013", Country: "US"},
			Items: []OrderItem{
				{SKU: "HW-LAP-M4M16", Name: "16-inch Max Developer Laptop (64GB / 2TB)", Category: "Laptops", Quantity: 1, UnitPrice: 3199.00, LineTotal: 3199.00, Status: "shipped"},
				{SKU: "ACC-SSD-NVME4", Name: "4TB Rugged NVMe Thunderbolt Scratch Drive", Category: "Storage", Quantity: 1, UnitPrice: 249.00, LineTotal: 249.00, Status: "shipped"},
			},
			Timeline: []OrderTimelineStep{
				{Step: "placed", Title: "Order Placed", Description: "Submitted under Applied AI Systems refresh program.", Timestamp: "2026-12-27T10:00:00Z", State: "completed"},
				{Step: "approved", Title: "Procurement Approved", Description: "MDM enrollment profile pre-bound to device serial.", Timestamp: "2026-12-27T11:20:00Z", State: "completed"},
				{Step: "shipped", Title: "In Transit with Carrier", Description: "Arrived at Newark sort facility.", Timestamp: "2026-12-28T19:40:00Z", State: "current"},
				{Step: "delivered", Title: "Scheduled Delivery", Description: "Delivery to Floor 8 IT Receiving.", Timestamp: "2026-12-30T16:00:00Z", State: "upcoming"},
			},
			Tags: []string{"ai-workstation", "storage", "mdm-enrolled"},
		},
		{
			OrderID:             id,
			OrderNumber:         "ORD-2026-" + suffix,
			Title:               "Field Reliability Portable Kit & Power Bank",
			Status:              "delivered",
			StatusLabel:         "Delivered",
			PaymentStatus:       "paid",
			Priority:            "standard",
			Currency:            "USD",
			ItemCount:           3,
			Subtotal:            617.00,
			ShippingFee:         15.00,
			Tax:                 50.56,
			Total:               682.56,
			CreatedAt:           "2026-12-22T15:05:00Z",
			UpdatedAt:           "2026-12-26T13:50:00Z",
			EstimatedDeliveryAt: "2026-12-26T18:00:00Z",
			Customer:            OrderCustomer{Name: "Enterprise Workspace Member", Department: "Site Reliability Engineering", CostCenter: "CC-3180", Location: "Denver, CO"},
			Shipping:            OrderShipping{Method: "Standard Ground", Carrier: "UPS Business", TrackingNumber: "1Z884SRE03" + suffix, Recipient: "SRE Operations", AddressLine1: "1700 Lincoln St, Suite 2200", City: "Denver", Region: "CO", PostalCode: "80203", Country: "US"},
			Items: []OrderItem{
				{SKU: "MON-PORT-16", Name: "16-inch OLED USB-C Portable Travel Display", Category: "Displays", Quantity: 1, UnitPrice: 349.00, LineTotal: 349.00, Status: "delivered"},
				{SKU: "PWR-GAN-140W", Name: "140W Multi-Port GaN Travel Charger & Battery", Category: "Power", Quantity: 2, UnitPrice: 134.00, LineTotal: 268.00, Status: "delivered"},
			},
			Timeline: []OrderTimelineStep{
				{Step: "placed", Title: "Order Placed", Description: "On-call travel kit request.", Timestamp: "2026-12-22T15:05:00Z", State: "completed"},
				{Step: "approved", Title: "Procurement Approved", Description: "Auto-approved under standard accessory threshold.", Timestamp: "2026-12-22T15:12:00Z", State: "completed"},
				{Step: "shipped", Title: "Dispatched via Carrier", Description: "Shipped via UPS Business.", Timestamp: "2026-12-23T09:40:00Z", State: "completed"},
				{Step: "delivered", Title: "Delivered", Description: "Received at Suite 2200 front desk.", Timestamp: "2026-12-26T13:50:00Z", State: "completed"},
			},
			Tags: []string{"on-call-kit", "sre", "delivered"},
		},
	}
	return templates[idx]
}

// BuildTicket returns a complete, deterministic Ticket payload for fixed demo IDs
// ("T8", "T9") as well as T-prefixed 18-digit autoDemoRecords IDs.
func BuildTicket(id string) any {
	switch id {
	case "T8":
		return Ticket{
			TicketID:     "T8",
			TicketNumber: "SUP-2026-0008",
			Subject:      "VPN split-tunnel route drops internal container registry traffic",
			Summary:      "Container image pulls (>50 MB layers) from registry.internal.company.com stall after TLS handshake when connected via the West Coast VPN concentrator.",
			Status:       "in_progress",
			StatusLabel:  "In Progress",
			Priority:     "high",
			Severity:     "sev2",
			Category:     "Network & Connectivity",
			Service:      "Corporate VPN",
			Environment:  "production",
			CreatedAt:    "2026-12-27T14:20:00Z",
			UpdatedAt:    "2026-12-28T16:05:00Z",
			Requester:    TicketPerson{Name: "Alex Rivera", Department: "Platform Engineering", Location: "Seattle, WA"},
			Assignee:     TicketAssignee{Name: "Jordan Kim", Team: "Core Network Operations", Queue: "netops-tier2"},
			SLA: TicketSLA{
				Policy:           "Gold 24h Resolution",
				FirstResponseAt:  "2026-12-27T14:38:00Z",
				ResolveBy:        "2026-12-29T14:20:00Z",
				Breached:         false,
				RemainingMinutes: 395,
			},
			AffectedAsset: TicketAsset{Name: "us-west-vpn-gw-02", Type: "VPN Concentrator", Region: "us-west-2"},
			Checklist: []TicketChecklistItem{
				{ID: "chk-1", Label: "Reproduce TLS stall on macOS 15 split-tunnel profile", Done: true},
				{ID: "chk-2", Label: "Apply TCP MSS clamping (1360 bytes) on us-west-vpn-gw-02", Done: true},
				{ID: "chk-3", Label: "Verify multi-layer container pull with requester", Done: false},
			},
			Comments: []TicketComment{
				{CommentID: "CMT-801", Author: "Alex Rivera", Role: "requester", CreatedAt: "2026-12-27T14:20:00Z", Body: "Pulling base images from registry.internal.company.com hangs right after the TLS handshake over Corporate VPN. Direct office Ethernet works normally."},
				{CommentID: "CMT-802", Author: "Jordan Kim", Role: "agent", CreatedAt: "2026-12-28T08:45:00Z", Body: "Packet capture on us-west-vpn-gw-02 confirmed PMTU blackholing on 1500-byte frames. Rolling out TCP MSS clamping to 1360 bytes."},
				{CommentID: "CMT-803", Author: "Jordan Kim", Role: "agent", CreatedAt: "2026-12-28T16:05:00Z", Body: "MSS rule is active on canary tunnel group west-b. Please reconnect VPN and test a multi-layer image pull."},
			},
			Tags: []string{"vpn", "mtu", "container-registry", "us-west"},
		}
	case "T9":
		return Ticket{
			TicketID:     "T9",
			TicketNumber: "SUP-2026-0009",
			Subject:      "Support console audit export times out for 30-day date ranges",
			Summary:      "CSV export in the internal ticket analytics dashboard fails after 30 seconds when filtering more than 14 days of regional queue history.",
			Status:       "waiting_on_customer",
			StatusLabel:  "Waiting on Customer",
			Priority:     "medium",
			Severity:     "sev3",
			Category:     "Internal Applications",
			Service:      "Support Analytics Portal",
			Environment:  "production",
			CreatedAt:    "2026-12-26T16:10:00Z",
			UpdatedAt:    "2026-12-28T11:25:00Z",
			Requester:    TicketPerson{Name: "Samira Patel", Department: "Customer Operations", Location: "Austin, TX"},
			Assignee:     TicketAssignee{Name: "Taylor Brooks", Team: "Internal Business Systems", Queue: "bizapps-tier2"},
			SLA: TicketSLA{
				Policy:           "Standard 72h Resolution",
				FirstResponseAt:  "2026-12-26T17:02:00Z",
				ResolveBy:        "2026-12-29T16:10:00Z",
				Breached:         false,
				RemainingMinutes: 505,
			},
			AffectedAsset: TicketAsset{Name: "analytics-export-worker", Type: "Kubernetes Deployment", Region: "us-central-1"},
			Checklist: []TicketChecklistItem{
				{ID: "chk-1", Label: "Add composite index on (queue_id, closed_at) in read replica", Done: true},
				{ID: "chk-2", Label: "Switch 30-day CSV generator to streaming cursor", Done: true},
				{ID: "chk-3", Label: "Confirm 30-day export completes under 5 seconds in Austin queue", Done: false},
			},
			Comments: []TicketComment{
				{CommentID: "CMT-901", Author: "Samira Patel", Role: "requester", CreatedAt: "2026-12-26T16:10:00Z", Body: "Generating the monthly queue SLA CSV for Customer Operations returns a gateway timeout whenever the window exceeds two weeks."},
				{CommentID: "CMT-902", Author: "Taylor Brooks", Role: "agent", CreatedAt: "2026-12-28T11:25:00Z", Body: "Deployed streaming export query and read-replica composite index (v2.14.3). Benchmark dropped from 34s to 2.1s—please retry your 30-day export."},
			},
			Tags: []string{"csv-export", "reporting", "performance", "support-portal"},
		}
	}

	idx, suffix := digitVariant(id, 3)
	templates := []Ticket{
		{
			TicketID:      id,
			TicketNumber:  "SUP-2026-" + suffix,
			Subject:       "Kubernetes namespace CPU quota increase for staging load test",
			Summary:       "Requesting temporary CPU limit expansion from 32 cores to 64 cores in namespace checkout-staging for Q1 peak-traffic replay.",
			Status:        "in_progress",
			StatusLabel:   "In Progress",
			Priority:      "medium",
			Severity:      "sev3",
			Category:      "Cloud & Kubernetes",
			Service:       "Internal Compute Platform",
			Environment:   "staging",
			CreatedAt:     "2026-12-28T09:00:00Z",
			UpdatedAt:     "2026-12-29T01:40:00Z",
			Requester:     TicketPerson{Name: "Enterprise Workspace Member", Department: "Checkout Platform", Location: "San Francisco, CA"},
			Assignee:      TicketAssignee{Name: "Casey Morgan", Team: "Kubernetes Platform SRE", Queue: "k8s-capacity"},
			SLA:           TicketSLA{Policy: "Standard 48h Fulfillment", FirstResponseAt: "2026-12-28T09:22:00Z", ResolveBy: "2026-12-30T09:00:00Z", Breached: false, RemainingMinutes: 980},
			AffectedAsset: TicketAsset{Name: "eks-staging-usw2 / checkout-staging", Type: "Kubernetes Namespace", Region: "us-west-2"},
			Checklist: []TicketChecklistItem{
				{ID: "chk-1", Label: "Verify node-pool headroom in eks-staging-usw2", Done: true},
				{ID: "chk-2", Label: "Merge ResourceQuota patch via GitOps PR #4812", Done: true},
				{ID: "chk-3", Label: "Auto-revert quota after load-test window closes", Done: false},
			},
			Comments: []TicketComment{
				{CommentID: "CMT-" + suffix + "-1", Author: "Enterprise Workspace Member", Role: "requester", CreatedAt: "2026-12-28T09:00:00Z", Body: "Running 2x checkout traffic replay tomorrow; current 32-core ResourceQuota throttles HPA at 14 replicas."},
				{CommentID: "CMT-" + suffix + "-2", Author: "Casey Morgan", Role: "agent", CreatedAt: "2026-12-29T01:40:00Z", Body: "Node pool has 180 spare vCPUs. ResourceQuota raised to 64 cores through 2027-01-02T00:00:00Z."},
			},
			Tags: []string{"kubernetes", "quota", "capacity", "staging"},
		},
		{
			TicketID:      id,
			TicketNumber:  "SUP-2026-" + suffix,
			Subject:       "Entra directory group mapping propagation for read-only audit role",
			Summary:       "Newly onboarded team members added to AD security group need read-only access reflected in internal gateway policy.",
			Status:        "waiting_on_customer",
			StatusLabel:   "Waiting on Customer",
			Priority:      "high",
			Severity:      "sev2",
			Category:      "Identity & Access",
			Service:       "MCP Gateway & SSO",
			Environment:   "production",
			CreatedAt:     "2026-12-27T18:15:00Z",
			UpdatedAt:     "2026-12-28T22:10:00Z",
			Requester:     TicketPerson{Name: "Enterprise Workspace Member", Department: "Security Compliance", Location: "New York, NY"},
			Assignee:      TicketAssignee{Name: "Riley Chen", Team: "Identity & Access Engineering", Queue: "iam-tier2"},
			SLA:           TicketSLA{Policy: "Gold 24h Resolution", FirstResponseAt: "2026-12-27T18:40:00Z", ResolveBy: "2026-12-29T18:15:00Z", Breached: false, RemainingMinutes: 615},
			AffectedAsset: TicketAsset{Name: "gateway.business.svc.cluster.local", Type: "Gateway Policy Store", Region: "us-east-1"},
			Checklist: []TicketChecklistItem{
				{ID: "chk-1", Label: "Confirm group object ID emitted in v2.0 access token", Done: true},
				{ID: "chk-2", Label: "Publish permissions.yaml v14 via ExternalSecret", Done: true},
				{ID: "chk-3", Label: "Have requester re-authenticate for fresh token claims", Done: false},
			},
			Comments: []TicketComment{
				{CommentID: "CMT-" + suffix + "-1", Author: "Enterprise Workspace Member", Role: "requester", CreatedAt: "2026-12-27T18:15:00Z", Body: "Added two auditors to the AD group 20 minutes ago, but tools/list still returns an empty tool set."},
				{CommentID: "CMT-" + suffix + "-2", Author: "Riley Chen", Role: "agent", CreatedAt: "2026-12-28T22:10:00Z", Body: "Gateway replicas loaded policy v14. Please sign in again so Entra issues a fresh access token containing the updated groups claim."},
			},
			Tags: []string{"entra-id", "rbac", "mcp-gateway", "policy-reload"},
		},
		{
			TicketID:      id,
			TicketNumber:  "SUP-2026-" + suffix,
			Subject:       "Go module proxy cache latency spike on cold Artifactory pulls",
			Summary:       "CI runners in eu-west-1 observe 8–12s latency when fetching newly tagged internal Go SDK versions through regional cache.",
			Status:        "resolved",
			StatusLabel:   "Resolved",
			Priority:      "low",
			Severity:      "sev4",
			Category:      "Developer Tooling",
			Service:       "Artifact Repository",
			Environment:   "production",
			CreatedAt:     "2026-12-25T11:30:00Z",
			UpdatedAt:     "2026-12-27T15:50:00Z",
			Requester:     TicketPerson{Name: "Enterprise Workspace Member", Department: "Developer Productivity", Location: "Denver, CO"},
			Assignee:      TicketAssignee{Name: "Avery Novak", Team: "Build & Release Platform", Queue: "devprod-artifacts"},
			SLA:           TicketSLA{Policy: "Standard 72h Resolution", FirstResponseAt: "2026-12-25T12:15:00Z", ResolveBy: "2026-12-28T11:30:00Z", Breached: false, RemainingMinutes: 0},
			AffectedAsset: TicketAsset{Name: "artifactory-edge-euw1", Type: "Artifact Edge Cache", Region: "eu-west-1"},
			Checklist: []TicketChecklistItem{
				{ID: "chk-1", Label: "Inspect upstream keep-alive pool saturation on edge proxy", Done: true},
				{ID: "chk-2", Label: "Increase upstream idle connection pool from 16 to 128", Done: true},
				{ID: "chk-3", Label: "Verify p95 cold module fetch drops below 400ms", Done: true},
			},
			Comments: []TicketComment{
				{CommentID: "CMT-" + suffix + "-1", Author: "Enterprise Workspace Member", Role: "requester", CreatedAt: "2026-12-25T11:30:00Z", Body: "Cold go mod download of newly tagged internal SDK releases takes ~10 seconds on EU runners."},
				{CommentID: "CMT-" + suffix + "-2", Author: "Avery Novak", Role: "agent", CreatedAt: "2026-12-27T15:50:00Z", Body: "Expanded TLS keep-alive pool on artifactory-edge-euw1; p95 fetch latency is down to 180ms."},
			},
			Tags: []string{"go-proxy", "artifactory", "ci-latency", "resolved"},
		},
	}
	return templates[idx]
}
