"""
forensics/detect/logdlr/model.py
================================
LogDLR Transformer Autoencoder architecture with Domain Discriminator (PRD §5.1).

Architecture (Zhou et al., IEEE TDSC 2025):
- Input: X in R^{w x d_e}, w = 20, d_e = 384.
- Positional Encoding: learnable/sinusoidal embedding added to inputs.
- Encoder: l TransformerEncoder layers + linear projection to latent Z in R^{d_z}.
- Decoder: linear projection d_z -> w * d_e, reshape, l Transformer layers, output X_hat.
- Domain Discriminator: 2 linear layers with LeakyReLU attached to Z via GradientReversalLayer.
- Anomaly score: RE(X) = ||X - X_hat||_2^2 (Paper Eq. 9).
"""

from __future__ import annotations

import math
from typing import Dict, Optional, Tuple

import torch
import torch.nn as nn
import torch.nn.functional as F

from forensics.detect.logdlr.grl import GradientReversalLayer


class PositionalEncoding(nn.Module):
    """Sinusoidal positional encoding for sequence tokens."""

    def __init__(self, d_model: int, max_len: int = 100) -> None:
        super().__init__()
        pe = torch.zeros(max_len, d_model)
        position = torch.arange(0, max_len, dtype=torch.float).unsqueeze(1)
        div_term = torch.exp(torch.arange(0, d_model, 2).float() * (-math.log(10000.0) / d_model))
        pe[:, 0::2] = torch.sin(position * div_term)
        pe[:, 1::2] = torch.cos(position * div_term)
        self.register_buffer("pe", pe.unsqueeze(0))  # shape: (1, max_len, d_model)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        # x shape: (B, seq_len, d_model)
        seq_len = x.size(1)
        return x + self.pe[:, :seq_len]


class DomainDiscriminator(nn.Module):
    """Adversarial domain classifier attached to latent Z via GRL."""

    def __init__(self, d_z: int = 256, n_domains: int = 2) -> None:
        super().__init__()
        self.grl = GradientReversalLayer(lambda_factor=1.0)
        hidden_dim = max(64, d_z // 2)
        self.net = nn.Sequential(
            nn.Linear(d_z, hidden_dim),
            nn.LeakyReLU(0.2, inplace=True),
            nn.Linear(hidden_dim, n_domains),
        )

    def set_lambda(self, lambda_factor: float) -> None:
        self.grl.set_lambda(lambda_factor)

    def forward(self, z: torch.Tensor) -> torch.Tensor:
        z_rev = self.grl(z)
        return self.net(z_rev)


class LogDLRModel(nn.Module):
    """
    Complete LogDLR Transformer Autoencoder with adversarial domain adaptation.

    Parameters
    ----------
    w : int
        Window sequence length (default 20).
    d_e : int
        Embedding dimension (default 384).
    d_z : int
        Latent space dimension (default 256 for small/laptop, 512 for paper).
    n_layers : int
        Number of Transformer layers l (default 2 for small, 4 for paper).
    n_heads : int
        Number of attention heads h (default 8 for small, 16 for paper).
    use_discriminator : bool
        Whether to attach domain discriminator (True for full model, False for ablation).
    """

    def __init__(
        self,
        w: int = 20,
        d_e: int = 384,
        d_z: int = 256,
        n_layers: int = 2,
        n_heads: int = 8,
        use_discriminator: bool = True,
    ) -> None:
        super().__init__()
        self.w = w
        self.d_e = d_e
        self.d_z = d_z
        self.n_layers = n_layers
        self.n_heads = n_heads
        self.use_discriminator = use_discriminator

        # 1. Positional Encoding
        self.pos_encoder = PositionalEncoding(d_model=d_e, max_len=max(100, w + 10))

        # 2. Encoder Transformer layers
        encoder_layer = nn.TransformerEncoderLayer(
            d_model=d_e,
            nhead=n_heads,
            dim_feedforward=d_e * 4,
            dropout=0.1,
            batch_first=True,
            norm_first=True,
        )
        self.encoder_transformer = nn.TransformerEncoder(encoder_layer, num_layers=n_layers)
        self.encoder_proj = nn.Linear(w * d_e, d_z)

        # 3. Decoder
        self.decoder_proj = nn.Linear(d_z, w * d_e)
        self.pos_decoder = PositionalEncoding(d_model=d_e, max_len=max(100, w + 10))
        decoder_layer = nn.TransformerEncoderLayer(
            d_model=d_e,
            nhead=n_heads,
            dim_feedforward=d_e * 4,
            dropout=0.1,
            batch_first=True,
            norm_first=True,
        )
        self.decoder_transformer = nn.TransformerEncoder(decoder_layer, num_layers=n_layers)

        # 4. Domain Discriminator
        if self.use_discriminator:
            self.discriminator = DomainDiscriminator(d_z=d_z, n_domains=2)
        else:
            self.discriminator = None

    def encode(self, x: torch.Tensor) -> torch.Tensor:
        """
        Encode X in R^{B x w x d_e} to latent Z in R^{B x d_z}.
        """
        b = x.size(0)
        x_pe = self.pos_encoder(x)
        h = self.encoder_transformer(x_pe)  # (B, w, d_e)
        h_flat = h.reshape(b, self.w * self.d_e)
        z = self.encoder_proj(h_flat)        # (B, d_z)
        return z

    def decode(self, z: torch.Tensor) -> torch.Tensor:
        """
        Decode latent Z in R^{B x d_z} back to reconstructed X_hat in R^{B x w x d_e}.
        """
        b = z.size(0)
        h_flat = self.decoder_proj(z)        # (B, w * d_e)
        h = h_flat.reshape(b, self.w, self.d_e)
        h_pe = self.pos_decoder(h)
        x_hat = self.decoder_transformer(h_pe) # (B, w, d_e)
        return x_hat

    def forward(
        self,
        x: torch.Tensor,
        lambda_factor: float = 1.0,
    ) -> Tuple[torch.Tensor, torch.Tensor, Optional[torch.Tensor]]:
        """
        Forward pass returning reconstructed X_hat, latent Z, and domain logits.
        """
        z = self.encode(x)
        x_hat = self.decode(z)

        domain_logits = None
        if self.discriminator is not None:
            self.discriminator.set_lambda(lambda_factor)
            domain_logits = self.discriminator(z)

        return x_hat, z, domain_logits

    @torch.no_grad()
    def compute_reconstruction_error(self, x: torch.Tensor) -> torch.Tensor:
        """
        Compute anomaly score RE(X) = ||X - X_hat||_2^2 per sequence (Paper Eq. 9).
        Returns 1D tensor of length B.
        """
        self.eval()
        z = self.encode(x)
        x_hat = self.decode(z)
        diff = x - x_hat
        # Squared Frobenius norm per sequence: sum over sequence len and embedding dim
        re = torch.sum(diff ** 2, dim=[1, 2])
        return re
