import json
import os
from collections import defaultdict
from copy import deepcopy


class VenomEvaluator:
    def __init__(self, findings, metadata=None):
        self.findings = findings
        self.metadata = metadata or {}

    def precision_at_k(self, k=None):
        if k is None:
            k = len(self.findings)
        top_k = self.findings[:k]
        if not top_k:
            return {"k": k, "precision": 0.0, "confirmed": 0, "likely": 0, "total": 0}

        confirmed = sum(1 for f in top_k
                        if f.get("triage", {}).get("verdict") == "confirmed"
                        or f.get("confirmed"))
        likely = sum(1 for f in top_k
                     if f.get("triage", {}).get("verdict") == "likely")
        true_positive = confirmed + likely

        return {
            "k": k,
            "precision": true_positive / len(top_k) if top_k else 0.0,
            "confirmed": confirmed,
            "likely": likely,
            "false_positive": sum(1 for f in top_k
                                  if f.get("triage", {}).get("verdict") == "false_positive"),
            "total": len(top_k),
        }

    def precision_curve(self, steps=None):
        if steps is None:
            n = len(self.findings)
            steps = sorted(set([1, 5, 10, 20, 50, 100, n]) & set(range(1, n + 1)))
        return [self.precision_at_k(k) for k in steps]

    def by_analyzer(self):
        analyzer_findings = defaultdict(list)
        for f in self.findings:
            for a in f.get("analyzers", [f.get("analyzer", "unknown")]):
                analyzer_findings[a].append(f)

        results = {}
        for analyzer, findings in sorted(analyzer_findings.items()):
            confirmed = sum(1 for f in findings
                            if f.get("triage", {}).get("verdict") in ("confirmed", "likely")
                            or f.get("confirmed"))
            results[analyzer] = {
                "total": len(findings),
                "confirmed": confirmed,
                "precision": confirmed / len(findings) if findings else 0.0,
            }
        return results

    def by_tier(self, tier_map=None):
        if tier_map is None:
            from venom.analyzers import get_analyzer_tier
            tier_map = {}
            for f in self.findings:
                for a in f.get("analyzers", []):
                    tier_map[a] = get_analyzer_tier(a)

        tier_findings = defaultdict(list)
        for f in self.findings:
            tiers = set()
            for a in f.get("analyzers", []):
                t = tier_map.get(a, 0)
                if t:
                    tiers.add(t)
            for t in tiers:
                tier_findings[t].append(f)

        results = {}
        for tier, findings in sorted(tier_findings.items()):
            confirmed = sum(1 for f in findings
                            if f.get("triage", {}).get("verdict") in ("confirmed", "likely")
                            or f.get("confirmed"))
            results[tier] = {
                "total": len(findings),
                "confirmed": confirmed,
                "precision": confirmed / len(findings) if findings else 0.0,
            }
        return results

    def ablation_study(self, ranked_with, findings_raw, ranker_factory):
        ablations = {
            "full": None,
            "no_taint": {"taint": 0.0},
            "no_centrality": {"centrality": 0.0},
            "no_corroboration": {"corroboration": 0.0},
            "severity_only": {"corroboration": 0.0, "taint": 0.0, "centrality": 0.0},
        }

        results = {}
        results["full"] = self.precision_curve()

        for name, weight_overrides in ablations.items():
            if name == "full":
                continue
            if weight_overrides is None:
                continue

            ablated_findings = deepcopy(findings_raw)
            ranker = ranker_factory(weight_overrides)
            ablated_ranked = ranker.rank(ablated_findings)

            evaluator = VenomEvaluator(ablated_ranked)
            results[name] = evaluator.precision_curve()

        return results

    def venom_vs_individual(self):
        analyzer_findings = defaultdict(list)
        for f in self.findings:
            for a in f.get("analyzers", [f.get("analyzer", "unknown")]):
                analyzer_findings[a].append(f)

        comparison = {"venom_union": self.precision_at_k()}

        for analyzer, findings in sorted(analyzer_findings.items()):
            findings_sorted = sorted(findings, key=lambda x: x.get("score", 0), reverse=True)
            evaluator = VenomEvaluator(findings_sorted)
            comparison[analyzer] = evaluator.precision_at_k()

        return comparison

    def severity_distribution(self):
        dist = defaultdict(lambda: {"total": 0, "confirmed": 0})
        for f in self.findings:
            sev = f.get("severity", "unknown")
            dist[sev]["total"] += 1
            if (f.get("triage", {}).get("verdict") in ("confirmed", "likely")
                    or f.get("confirmed")):
                dist[sev]["confirmed"] += 1
        return dict(dist)

    def cwe_distribution(self):
        dist = defaultdict(lambda: {"total": 0, "confirmed": 0, "name": ""})
        for f in self.findings:
            cwe = f.get("cwe_id", 0)
            if cwe:
                label = f"CWE-{cwe}"
                dist[label]["total"] += 1
                dist[label]["name"] = f.get("cwe_name", "")
                if (f.get("triage", {}).get("verdict") in ("confirmed", "likely")
                        or f.get("confirmed")):
                    dist[label]["confirmed"] += 1
        return dict(dist)

    def generate_report(self, output_path=None):
        report = {
            "precision_curve": self.precision_curve(),
            "by_analyzer": self.by_analyzer(),
            "by_tier": self.by_tier(),
            "venom_vs_individual": self.venom_vs_individual(),
            "severity_distribution": self.severity_distribution(),
            "cwe_distribution": self.cwe_distribution(),
            "total_findings": len(self.findings),
            "metadata": self.metadata,
        }
        if output_path:
            with open(output_path, "w") as fp:
                json.dump(report, fp, indent=2)
        return report

    def print_summary(self):
        print("\n  ══ Evaluation Summary ══")

        curve = self.precision_curve()
        print("\n  Precision@k:")
        for point in curve:
            print(f"    @{point['k']:4d}: {point['precision']:.1%}  "
                  f"({point['confirmed']} confirmed, {point['likely']} likely, "
                  f"{point['false_positive']} FP / {point['total']} total)")

        by_analyzer = self.by_analyzer()
        print("\n  By analyzer:")
        for name, stats in by_analyzer.items():
            print(f"    {name:20s}: {stats['total']:3d} findings, "
                  f"{stats['confirmed']:3d} confirmed ({stats['precision']:.1%})")

        comparison = self.venom_vs_individual()
        print("\n  Venom vs individual:")
        for name, stats in comparison.items():
            print(f"    {name:20s}: precision={stats['precision']:.1%} "
                  f"({stats['confirmed']} confirmed / {stats['total']} total)")
