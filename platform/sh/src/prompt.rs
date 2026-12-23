//! Expand a prompt template without evaluating a shell command.

use super::{Host, PROMPT, Shell};
use conch_parser::{ast as a, lexer::Lexer, parse::DefaultParser};

const MAX_PROMPT: usize = 1024;
type Error = &'static str;

impl<H: Host> Shell<H> {
    pub(super) fn expand_prompt(&mut self, out: &mut String) -> Result<(), Error> {
        let template = match self.vars.get("PS1") {
            Some(text) if text.len() > MAX_PROMPT => return Err("template exceeds 1024 bytes"),
            Some(text) => text.clone(),
            None => PROMPT.into(),
        };
        if template.chars().any(char::is_control) {
            return Err("control characters in the prompt template");
        }

        let mut rest = template.as_str();
        while let Some(at) = rest.find(['$', '`', '\\']) {
            append(out, &rest[..at], false)?;
            rest = &rest[at..];
            match rest.as_bytes()[0] {
                b'`' => return Err("command substitution is unsupported"),
                b'\\' => {
                    rest = &rest[1..];
                    if rest.starts_with(['$', '`', '\\', '"']) {
                        append(out, &rest[..1], false)?;
                        rest = &rest[1..];
                    } else {
                        append(out, "\\", false)?;
                    }
                }
                _ => {
                    let mut parser = DefaultParser::new(Lexer::new(rest.chars()));
                    let word = parser
                        .parameter()
                        .map_err(|_| "invalid parameter expansion")?;
                    self.prompt_word(&word, out, false)?;
                    rest = &rest[parser.pos().byte..];
                }
            }
        }
        append(out, rest, false)?;
        if out.chars().any(char::is_control) {
            return Err("control characters in the expanded prompt");
        }
        Ok(())
    }

    fn prompt_word(
        &mut self,
        word: &a::TopLevelWord<String>,
        out: &mut String,
        pattern: bool,
    ) -> Result<(), Error> {
        let parts = match &word.0 {
            a::ComplexWord::Single(part) => std::slice::from_ref(part),
            a::ComplexWord::Concat(parts) => parts.as_slice(),
        };
        for part in parts {
            match part {
                a::Word::SingleQuoted(text) => append(out, text, pattern)?,
                a::Word::DoubleQuoted(parts) => {
                    for part in parts {
                        self.prompt_part(part, out, false, pattern)?;
                    }
                }
                a::Word::Simple(part) => self.prompt_part(part, out, pattern, pattern)?,
            }
        }
        Ok(())
    }

    fn prompt_part(
        &mut self,
        part: &a::DefaultSimpleWord,
        out: &mut String,
        pattern: bool,
        quote_pattern: bool,
    ) -> Result<(), Error> {
        use a::SimpleWord::*;
        match part {
            Literal(text) => append(out, text, !pattern && quote_pattern),
            Escaped(text) => append(out, text, quote_pattern),
            Param(param) => append(out, &self.parameter(param), !pattern && quote_pattern),
            Subst(sub) => append(
                out,
                &self.prompt_substitution(sub)?,
                !pattern && quote_pattern,
            ),
            Star => append(out, "*", !pattern && quote_pattern),
            Question => append(out, "?", !pattern && quote_pattern),
            SquareOpen => append(out, "[", !pattern && quote_pattern),
            SquareClose => append(out, "]", !pattern && quote_pattern),
            Tilde => append(out, "~", false),
            Colon => append(out, ":", false),
        }
    }

    fn prompt_substitution(
        &mut self,
        sub: &a::DefaultParameterSubstitution,
    ) -> Result<String, Error> {
        use a::ParameterSubstitution::*;
        let (param, word, suffix, largest) = match sub {
            Command(_) => return Err("command substitution is unsupported"),
            Arith(_) => return Err("arithmetic expansion is unsupported"),
            Len(param) => return Ok(self.parameter(param).chars().count().to_string()),
            Default(null, param, word)
            | Assign(null, param, word)
            | Error(null, param, word)
            | Alternative(null, param, word) => {
                let set = self.param_set(param, *null);
                let alternate = matches!(sub, Alternative(..));
                if set != alternate {
                    return Ok(if alternate {
                        String::new()
                    } else {
                        self.parameter(param)
                    });
                }
                if matches!(sub, Error(..)) {
                    return Err("required parameter is unset or empty");
                }
                let mut value = String::new();
                if let Some(word) = word {
                    self.prompt_word(word, &mut value, false)?;
                }
                if matches!(sub, Assign(..)) {
                    let a::Parameter::Var(name) = param else {
                        return Err("cannot assign a special parameter");
                    };
                    self.vars.insert(name.clone(), value.clone());
                }
                return Ok(value);
            }
            RemoveSmallestSuffix(param, word) => (param, word, true, false),
            RemoveLargestSuffix(param, word) => (param, word, true, true),
            RemoveSmallestPrefix(param, word) => (param, word, false, false),
            RemoveLargestPrefix(param, word) => (param, word, false, true),
        };
        let value = self.parameter(param);
        if value.len() > MAX_PROMPT {
            return Err("parameter for pattern removal exceeds 1024 bytes");
        }
        let mut pattern = String::new();
        if let Some(word) = word {
            self.prompt_word(word, &mut pattern, true)?;
        }
        let pattern = glob::Pattern::new(&pattern).map_err(|_| "invalid parameter pattern")?;
        let mut cuts = value
            .char_indices()
            .map(|(index, _)| index)
            .chain([value.len()]);
        let matches = |&index: &usize| {
            pattern.matches(if suffix {
                &value[index..]
            } else {
                &value[..index]
            })
        };
        let cut = if suffix == largest {
            cuts.find(matches)
        } else {
            cuts.rfind(matches)
        };
        Ok(match cut {
            Some(index) if suffix => value[..index].into(),
            Some(index) => value[index..].into(),
            None => value,
        })
    }
}

fn append(out: &mut String, text: &str, escape_pattern: bool) -> Result<(), Error> {
    if text.len() > MAX_PROMPT - out.len() {
        return Err("expanded prompt exceeds 1024 bytes");
    }
    if escape_pattern {
        let escaped = glob::Pattern::escape(text);
        return append(out, &escaped, false);
    }
    out.push_str(text);
    Ok(())
}
