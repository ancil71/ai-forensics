"""
forensics/detect/logdlr/grl.py
==============================
Gradient Reversal Layer (GRL) and Ganin-Lempitsky lambda schedule (PRD Phase 5).

Key properties:
- Forward pass: acts as an exact identity function.
- Backward pass: multiplies gradients by -lambda to reverse gradient flow,
  enforcing min-max adversarial domain invariance (Zhou et al., Eq. 16).
- Lambda warmup: lambda(p) = 2 / (1 + exp(-10 * p)) - 1 where p in [0, 1].
"""

from __future__ import annotations

import numpy as np
import torch
import torch.nn as nn


class GradientReversalFunction(torch.autograd.Function):
    """Autograd function reversing gradient with scaling factor."""

    @staticmethod
    def forward(ctx, x: torch.Tensor, lambda_factor: float) -> torch.Tensor:
        ctx.lambda_factor = float(lambda_factor)
        return x.view_as(x)

    @staticmethod
    def backward(ctx, grad_output: torch.Tensor):
        # Reverse and scale gradient
        grad_input = grad_output.neg() * ctx.lambda_factor
        return grad_input, None


class GradientReversalLayer(nn.Module):
    """Module wrapper for GradientReversalFunction."""

    def __init__(self, lambda_factor: float = 1.0) -> None:
        super().__init__()
        self.lambda_factor = lambda_factor

    def set_lambda(self, lambda_factor: float) -> None:
        self.lambda_factor = float(lambda_factor)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return GradientReversalFunction.apply(x, self.lambda_factor)


def compute_lambda(progress: float) -> float:
    """
    Compute Ganin & Lempitsky (2015) lambda factor for training progress in [0, 1].
    lambda(p) = 2 / (1 + exp(-10 * p)) - 1.
    """
    p = float(np.clip(progress, 0.0, 1.0))
    val = 2.0 / (1.0 + np.exp(-10.0 * p)) - 1.0
    return float(val)
