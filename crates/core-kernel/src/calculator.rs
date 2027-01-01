//! Deterministic calculator and unit conversion engine for the hot path.

use std::fmt;

#[derive(Clone, Debug, PartialEq)]
pub struct CalculationResult {
    pub expression: String,
    pub value: f64,
    pub display: String,
    pub unit: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum CalculatorError {
    Empty,
    InvalidExpression(String),
    DivisionByZero,
    UnknownFunction(String),
    UnknownUnit(String),
    InvalidConversion,
    NonFinite,
}

impl fmt::Display for CalculatorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "empty expression"),
            Self::InvalidExpression(v) => write!(f, "invalid expression: {v}"),
            Self::DivisionByZero => write!(f, "division by zero"),
            Self::UnknownFunction(v) => write!(f, "unknown function: {v}"),
            Self::UnknownUnit(v) => write!(f, "unknown unit: {v}"),
            Self::InvalidConversion => write!(f, "invalid conversion"),
            Self::NonFinite => write!(f, "non-finite result"),
        }
    }
}
impl std::error::Error for CalculatorError {}

#[derive(Clone, Copy, Debug, Default)]
pub struct Calculator;

impl Calculator {
    pub fn evaluate(&self, expression: &str) -> Result<CalculationResult, CalculatorError> {
        let input = expression.trim();
        if input.is_empty() {
            return Err(CalculatorError::Empty);
        }
        if input.len() > 1024 {
            return Err(CalculatorError::InvalidExpression(
                "expression exceeds 1024 bytes".into(),
            ));
        }
        if let Some(result) = self.convert(input)? {
            return Ok(result);
        }
        let value = if let Some(rest) = input.strip_prefix("hex ") {
            parse_radix(rest, 16)?
        } else if let Some(rest) = input.strip_prefix("bin ") {
            parse_radix(rest, 2)?
        } else {
            Parser::new(input).parse()?
        };
        finite(value)?;
        Ok(CalculationResult {
            expression: input.to_owned(),
            value,
            display: format_number(value),
            unit: None,
        })
    }

    fn convert(&self, input: &str) -> Result<Option<CalculationResult>, CalculatorError> {
        let lower = input.to_ascii_lowercase();
        let separators = [" to ", " in ", " -> "];
        let Some((left, right)) = separators
            .iter()
            .find_map(|separator| lower.split_once(separator))
        else {
            return Ok(None);
        };
        let target = right.trim();
        let mut parts = left
            .split_whitespace()
            .map(ToOwned::to_owned)
            .collect::<Vec<String>>();
        if parts.len() < 2 {
            if let Some((number, unit)) = split_attached_unit(left.trim()) {
                parts = vec![number.to_owned(), unit.to_owned()];
            } else {
                return Err(CalculatorError::InvalidConversion);
            }
        }
        let Some(unit) = parts.pop() else {
            return Err(CalculatorError::InvalidConversion);
        };
        let number = parts.join(" ");
        let value = Parser::new(&number).parse()?;
        let converted = convert_value(value, &unit, target)?;
        finite(converted)?;
        Ok(Some(CalculationResult {
            expression: input.trim().to_owned(),
            value: converted,
            display: format_number(converted),
            unit: Some(target.to_owned()),
        }))
    }
}

fn parse_radix(value: &str, radix: u32) -> Result<f64, CalculatorError> {
    let cleaned = value.trim().replace('_', "");
    if cleaned.is_empty() {
        return Err(CalculatorError::InvalidExpression(value.to_owned()));
    }
    u64::from_str_radix(&cleaned, radix)
        .map(|v| v as f64)
        .map_err(|_| CalculatorError::InvalidExpression(value.to_owned()))
}
fn finite(value: f64) -> Result<(), CalculatorError> {
    if value.is_finite() {
        Ok(())
    } else {
        Err(CalculatorError::NonFinite)
    }
}

fn format_number(value: f64) -> String {
    if value == 0.0 {
        "0".into()
    } else if value.fract().abs() < f64::EPSILON {
        format!("{value:.0}")
    } else {
        let fixed = format!("{value:.12}")
            .trim_end_matches('0')
            .trim_end_matches('.')
            .to_owned();
        if fixed == "0" || fixed == "-0" {
            format!("{value:.12e}")
                .replace("e+", "e")
                .replace("e-0", "e-")
        } else {
            fixed
        }
    }
}

fn split_attached_unit(value: &str) -> Option<(String, String)> {
    let lower = value.to_ascii_lowercase();
    [
        "rem", "km", "mi", "kg", "lb", "px", "gb", "mb", "kb", "c", "f",
    ]
    .iter()
    .find_map(|unit| {
        lower
            .strip_suffix(unit)
            .map(|number| (number.to_owned(), (*unit).to_owned()))
    })
    .filter(|(number, _)| !number.is_empty())
}

/// Convenience function for callers that do not need to retain an engine.
pub fn evaluate(expression: &str) -> Result<CalculationResult, CalculatorError> {
    Calculator.evaluate(expression)
}

pub fn evaluate_expression(expression: &str) -> Result<f64, CalculatorError> {
    Ok(Calculator.evaluate(expression)?.value)
}

fn convert_value(value: f64, from: &str, to: &str) -> Result<f64, CalculatorError> {
    let from = from.trim().to_ascii_lowercase();
    let to = to.trim().to_ascii_lowercase();
    if from == to {
        return Ok(value);
    }
    let result = match (from.as_str(), to.as_str()) {
        ("km", "mi") => value * 0.621_371_192,
        ("mi", "km") => value / 0.621_371_192,
        ("kg", "lb") => value * 2.204_622_621,
        ("lb", "kg") => value / 2.204_622_621,
        ("c", "f") => value * 9.0 / 5.0 + 32.0,
        ("f", "c") => (value - 32.0) * 5.0 / 9.0,
        ("px", "rem") => value / 16.0,
        ("rem", "px") => value * 16.0,
        ("gb", "mb") => value * 1024.0,
        ("mb", "gb") => value / 1024.0,
        ("mb", "kb") => value * 1024.0,
        ("kb", "mb") => value / 1024.0,
        ("gb", "kb") => value * 1024.0 * 1024.0,
        ("kb", "gb") => value / (1024.0 * 1024.0),
        _ => {
            return Err(if is_unit(from.as_str()) && is_unit(to.as_str()) {
                CalculatorError::InvalidConversion
            } else {
                CalculatorError::UnknownUnit(format!("{from} or {to}"))
            });
        }
    };
    Ok(result)
}
fn is_unit(value: &str) -> bool {
    matches!(
        value,
        "km" | "mi" | "kg" | "lb" | "c" | "f" | "px" | "rem" | "gb" | "mb" | "kb"
    )
}

struct Parser<'a> {
    input: &'a [u8],
    pos: usize,
    depth: usize,
}
impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }
    fn parse(mut self) -> Result<f64, CalculatorError> {
        let value = self.expr()?;
        self.ws();
        if self.pos != self.input.len() {
            return Err(CalculatorError::InvalidExpression(
                String::from_utf8_lossy(&self.input[self.pos..]).into_owned(),
            ));
        }
        Ok(value)
    }
    fn expr(&mut self) -> Result<f64, CalculatorError> {
        self.enter_depth()?;
        let result = (|| {
            let mut value = self.term()?;
            loop {
                self.ws();
                if self.take(b'+') {
                    value += self.term()?;
                } else if self.take(b'-') {
                    value -= self.term()?;
                } else {
                    break;
                }
            }
            Ok(value)
        })();
        self.leave_depth();
        result
    }
    fn term(&mut self) -> Result<f64, CalculatorError> {
        let mut value = self.power()?;
        loop {
            self.ws();
            if self.take(b'*') {
                value *= self.power()?;
            } else if self.take(b'/') {
                let divisor = self.power()?;
                if divisor == 0.0 {
                    return Err(CalculatorError::DivisionByZero);
                }
                value /= divisor;
            } else if self.take(b'%') {
                let divisor = self.power()?;
                if divisor == 0.0 {
                    return Err(CalculatorError::DivisionByZero);
                }
                value %= divisor;
            } else {
                break;
            }
        }
        Ok(value)
    }
    fn power(&mut self) -> Result<f64, CalculatorError> {
        self.enter_depth()?;
        let result = (|| {
            let left = self.unary()?;
            self.ws();
            if self.take(b'^') {
                Ok(left.powf(self.power()?))
            } else {
                Ok(left)
            }
        })();
        self.leave_depth();
        result
    }
    fn unary(&mut self) -> Result<f64, CalculatorError> {
        self.enter_depth()?;
        let result = (|| {
            self.ws();
            if self.take(b'+') {
                self.unary()
            } else if self.take(b'-') {
                Ok(-self.unary()?)
            } else {
                self.primary()
            }
        })();
        self.leave_depth();
        result
    }
    fn primary(&mut self) -> Result<f64, CalculatorError> {
        self.ws();
        if self.take(b'(') {
            let value = self.expr()?;
            self.ws();
            if !self.take(b')') {
                return Err(CalculatorError::InvalidExpression("missing )".into()));
            }
            return self.postfix(value);
        }
        if self.pos < self.input.len()
            && (self.input[self.pos].is_ascii_alphabetic() || self.input[self.pos] == b'_')
        {
            let name = self.ident();
            self.ws();
            if !self.take(b'(') {
                return Err(CalculatorError::UnknownFunction(name));
            }
            let value = self.expr()?;
            self.ws();
            if !self.take(b')') {
                return Err(CalculatorError::InvalidExpression("missing )".into()));
            }
            let value = match name.to_ascii_lowercase().as_str() {
                "sqrt" => value.sqrt(),
                "abs" => value.abs(),
                "round" => value.round(),
                _ => return Err(CalculatorError::UnknownFunction(name)),
            };
            return self.postfix(value);
        }
        if self.pos + 2 <= self.input.len()
            && self.input[self.pos] == b'0'
            && matches!(self.input[self.pos + 1], b'x' | b'X' | b'b' | b'B')
        {
            let radix = if matches!(self.input[self.pos + 1], b'x' | b'X') {
                16
            } else {
                2
            };
            self.pos += 2;
            let start = self.pos;
            while self.pos < self.input.len()
                && (self.input[self.pos].is_ascii_hexdigit()
                    || (radix == 2 && matches!(self.input[self.pos], b'0' | b'1'))
                    || self.input[self.pos] == b'_')
            {
                self.pos += 1;
            }
            if start == self.pos {
                return Err(CalculatorError::InvalidExpression(
                    "missing radix digits".into(),
                ));
            }
            let digits = String::from_utf8_lossy(&self.input[start..self.pos]).replace('_', "");
            let value = u64::from_str_radix(&digits, radix)
                .map(|value| value as f64)
                .map_err(|_| CalculatorError::InvalidExpression(digits))?;
            return self.postfix(value);
        }
        let start = self.pos;
        while self.pos < self.input.len()
            && (self.input[self.pos].is_ascii_digit()
                || matches!(self.input[self.pos], b'.' | b','))
        {
            self.pos += 1;
        }
        if start == self.pos {
            return Err(CalculatorError::InvalidExpression("expected number".into()));
        }
        let raw = String::from_utf8_lossy(&self.input[start..self.pos]);
        let mut text = normalize_number(&raw)?;
        if text == "." {
            return Err(CalculatorError::InvalidExpression(text));
        }
        let value = text
            .parse::<f64>()
            .map_err(|_| CalculatorError::InvalidExpression(std::mem::take(&mut text)))?;
        self.postfix(value)
    }
    fn postfix(&mut self, mut value: f64) -> Result<f64, CalculatorError> {
        self.ws();
        if self.pos < self.input.len() && self.input[self.pos] == b'%' {
            let mut next = self.pos + 1;
            while next < self.input.len() && self.input[next].is_ascii_whitespace() {
                next += 1;
            }
            let starts_factor = next < self.input.len()
                && (self.input[next].is_ascii_digit()
                    || self.input[next].is_ascii_alphabetic()
                    || self.input[next] == b'('
                    || self.input[next] == b'_'
                    || self.input[next] == b'+'
                    || self.input[next] == b'-');
            // `%` followed by a factor is modulo.  Otherwise it is the
            // postfix percentage marker used in natural-language input.
            if !starts_factor && self.take(b'%') {
                value /= 100.0;
            }
        }
        Ok(value)
    }
    fn ident(&mut self) -> String {
        let start = self.pos;
        while self.pos < self.input.len()
            && (self.input[self.pos].is_ascii_alphanumeric() || self.input[self.pos] == b'_')
        {
            self.pos += 1;
        }
        String::from_utf8_lossy(&self.input[start..self.pos]).into_owned()
    }
    fn ws(&mut self) {
        while self.pos < self.input.len() && self.input[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }
    fn take(&mut self, byte: u8) -> bool {
        if self.pos < self.input.len() && self.input[self.pos] == byte {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn enter_depth(&mut self) -> Result<(), CalculatorError> {
        self.depth = self.depth.saturating_add(1);
        if self.depth > 64 {
            self.depth = self.depth.saturating_sub(1);
            Err(CalculatorError::InvalidExpression(
                "max nesting depth exceeded".into(),
            ))
        } else {
            Ok(())
        }
    }

    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }
}

fn normalize_number(raw: &str) -> Result<String, CalculatorError> {
    let Some((whole, fraction)) = raw.split_once('.') else {
        validate_grouped_integer(raw)?;
        return Ok(raw.replace(',', ""));
    };
    if fraction.contains(',') {
        return Err(CalculatorError::InvalidExpression(
            "invalid thousands separator".into(),
        ));
    }
    validate_grouped_integer(whole)?;
    Ok(format!("{}.{}", whole.replace(',', ""), fraction))
}

fn validate_grouped_integer(value: &str) -> Result<(), CalculatorError> {
    if !value.contains(',') {
        return Ok(());
    }
    let groups = value.split(',').collect::<Vec<_>>();
    let valid = groups.first().is_some_and(|group| {
        !group.is_empty() && group.len() <= 3 && group.bytes().all(|byte| byte.is_ascii_digit())
    }) && groups
        .iter()
        .skip(1)
        .all(|group| group.len() == 3 && group.bytes().all(|byte| byte.is_ascii_digit()));
    if valid {
        Ok(())
    } else {
        Err(CalculatorError::InvalidExpression(
            "invalid thousands separator".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::{Calculator, CalculatorError};

    fn value(expression: &str) -> f64 {
        Calculator
            .evaluate(expression)
            .expect("valid calculator expression")
            .value
    }

    #[test]
    fn arithmetic_obeys_precedence_and_postfix_percent() {
        assert_eq!(value("1,000 + 2 * 3"), 1006.0);
        assert_eq!(value("(2 + 3)^2"), 25.0);
        assert_eq!(value("50% * 200"), 100.0);
    }

    #[test]
    fn functions_and_radix_are_supported() {
        assert_eq!(value("sqrt(9) + abs(-2) + round(1.6)"), 7.0);
        assert_eq!(value("0xff"), 255.0);
        assert_eq!(value("0xff + 0b1"), 256.0);
        assert_eq!(value("hex ff"), 255.0);
        assert_eq!(value("bin 101"), 5.0);
    }

    #[test]
    fn common_unit_conversions_are_supported() {
        assert!((value("1 km to mi") - 0.621371192).abs() < 1e-9);
        assert_eq!(value("32 f to c"), 0.0);
        assert_eq!(value("1 rem to px"), 16.0);
        assert_eq!(value("1 gb to mb"), 1024.0);
        assert_eq!(value("10 % 3"), 1.0);
        assert_eq!(value("100px to rem"), 6.25);
        assert_eq!(value("32F to C"), 0.0);
        assert_eq!(value("10 % -3"), 1.0);
        assert_eq!(
            Calculator.evaluate("-0.0").expect("negative zero").display,
            "0"
        );
        assert_eq!(
            Calculator
                .evaluate("0.000000001")
                .expect("small value")
                .display,
            "0.000000001"
        );
        assert_ne!(
            Calculator
                .evaluate("0.0000000000001")
                .expect("very small value")
                .display,
            "0"
        );
    }

    #[test]
    fn invalid_math_fails_closed() {
        assert!(matches!(
            Calculator.evaluate("1 / 0"),
            Err(CalculatorError::DivisionByZero)
        ));
        assert!(Calculator.evaluate("sqrt(").is_err());
        assert!(Calculator.evaluate("1 nope to km").is_err());
        assert!(Calculator.evaluate("1,00").is_err());
        assert!(Calculator.evaluate(&"(".repeat(20_000)).is_err());
        assert!(Calculator.evaluate(&"-".repeat(20_000)).is_err());
        assert!(Calculator.evaluate(&("2^".repeat(2_000) + "2")).is_err());
    }
}
