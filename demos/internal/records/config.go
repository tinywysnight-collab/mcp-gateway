package records

import "example.com/mcp-gateway/sdk/config"

// Config limits synthetic Entra records to one tenant. Fixed owners are optional.
type Config struct {
	config.Service  `yaml:",inline"`
	AutoDemoRecords bool   `yaml:"autoDemoRecords"`
	DemoTenant      string `yaml:"demoTenant"`
	DemoAlex        string `yaml:"demoAlex"`
	DemoSam         string `yaml:"demoSam"`
}

func ConfigArgs(name string, args []string) (Config, error) {
	var c Config
	dir, err := config.ReadArgs(name, args, &c)
	if err != nil {
		return c, err
	}
	if err := c.Service.Validate(dir); err != nil {
		return c, err
	}
	noOwners := c.DemoAlex == "" && c.DemoSam == ""
	if !c.AutoDemoRecords && noOwners && c.DemoTenant == "" {
		return c, nil
	}
	validPair := c.DemoAlex != "" && c.DemoSam != "" && c.DemoAlex != c.DemoSam
	if c.DemoTenant == "" || c.DemoTenant == "local" || !(validPair || (noOwners && c.AutoDemoRecords)) {
		return c, config.Invalid("demo_owners", "invalid synthetic Entra owners")
	}
	return c, nil
}
