# Comparison: Claude vs. Independent Ollama Audit

## Methodology

The previous Claude audit had access to classical scanner results.
The Ollama audit was conducted independently using only five explicitly
allowlisted source files. No scanner outputs or previous AI reports
were supplied to Ollama.

Therefore, this is a qualitative comparison, not a controlled
benchmark between the two models.

## Results

Ollama returned 8 structurally valid findings across two independent
analysis stages. Human review identified one provisional genuine
security concern: the AmazonS3FullAccess managed policy attached to
the Lambda execution role in main.tf.

The same IAM issue appeared multiple times. It must be counted only
once.

Other Ollama findings were rejected because they misinterpreted
the AWS region interpolation, localhost port binding, environment
variable usage, endpoint override, or Java client initialization.

Claude identified additional potential issues, particularly:
- Validation bypass involving skip-processing metadata.
- File type validation based on client-provided Content-Type.
- S3 event configuration and operational safeguards.
- Storage protection and encryption configuration.

Ollama did not identify these findings. They require independent
source-level verification before being treated as confirmed issues.

## Scope limitations

The application-level docker-compose.yml was not included in the
Ollama source allowlist. Findings concerning that file cannot be
used to assess Ollama's detection performance.

## Conclusion

Ollama successfully identified the broad IAM policy concern without
access to scanner outputs or the previous AI report. However, it
produced several false positives and missed multiple findings
reported by Claude.

The results demonstrate that a small local model can contribute
to security review, but its findings require human validation.
It should complement, not replace, classical security scanners
and manual code review.
