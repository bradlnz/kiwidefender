package main

import (
	"fmt"
	"math"
	"strings"
)

type ChartSeries struct {
	Label, Color string
	Values       []*float64
}
type ChartData struct {
	Title, Unit string
	Labels      []string
	Series      []ChartSeries
	Max         float64
}

func (c *ChartData) Scale() float64 {
	m := c.Max
	for _, s := range c.Series {
		for _, v := range s.Values {
			if v != nil {
				m = math.Max(m, *v)
			}
		}
	}
	return math.Max(m, 1)
}
func (c *ChartData) HasValues() bool {
	for _, s := range c.Series {
		for _, v := range s.Values {
			if v != nil {
				return true
			}
		}
	}
	return false
}
func (c *ChartData) X(i int) float64         { return 48 + float64(i)*568/float64(max(1, len(c.Labels)-1)) }
func (c *ChartData) Y(value float64) float64 { return 154 - value/c.Scale()*136 }
func (c *ChartData) Path(s ChartSeries) string {
	var path strings.Builder
	move := true
	for i, v := range s.Values {
		if v == nil {
			move = true
			continue
		}
		command := "L"
		if move {
			command = "M"
		}
		fmt.Fprintf(&path, "%s%.2f %.2f ", command, c.X(i), c.Y(*v))
		move = false
	}
	return path.String()
}
func (c *ChartData) Value(v *float64) string {
	if v == nil {
		return "No sample"
	}
	return fmt.Sprintf("%.2f %s", *v, c.Unit)
}
func (c *ChartData) Tick(v float64) string {
	if v >= 1000 {
		return fmt.Sprintf("%.1fk", v/1000)
	}
	return fmt.Sprintf("%.1f", v)
}
func chartValue(v *float64) float64 {
	if v == nil {
		return 0
	}
	return *v
}
