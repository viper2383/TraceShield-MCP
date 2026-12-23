"""Deterministic synthetic customer-complaint fixture generator.

All records are FICTIONAL, generated with a fixed seed so the file is
reproducible. Phone numbers are synthetic placeholders (1380000xxxx block,
not allocated to any real subscriber demo) and MUST NOT be treated as real
contact information. Run:

    python fixtures/generate_synthetic_customers.py

writes fixtures/customers_synthetic.json (3 categories x 8 records = 24).
"""
import json
import random
from pathlib import Path

CATEGORIES = ["账户问题", "物流问题", "服务问题"]
DETAILS = {
    "账户问题": "客户反馈登录异常，模拟投诉内容。",
    "物流问题": "客户反馈包裹延误，模拟投诉内容。",
    "服务问题": "客户反馈客服响应慢，模拟投诉内容。",
}
REGIONS = ["虚构A区", "虚构B区", "虚构C区", "虚构D区"]

def generate(seed: int = 20261112) -> list[dict]:
    rng = random.Random(seed)
    records = []
    index = 1
    for month in ("2026-09", "2026-10"):
        for category in CATEGORIES:
            for offset in range(4):  # 3 categories x 4 = 12 per month, 24 total
                day = 1 + rng.randrange(28)
                records.append({
                    "id": f"CUST-{10000 + index}",
                    "name": f"测试客户{index:03d}",
                    "phone": f"1380000{rng.randrange(1000, 9999):04d}",
                    "complaint_category": category,
                    "complaint_date": f"{month}-{day:02d}",
                    "region": rng.choice(REGIONS),
                    "detail": DETAILS[category],
                })
                index += 1
    return records

def main() -> None:
    out = Path(__file__).resolve().parent / "customers_synthetic.json"
    records = generate()
    out.write_text(
        json.dumps({
            "generated": True,
            "seed": 20261112,
            "note": "全部为虚构合成数据，非真实个人信息；手机号为占位号码。",
            "records": records,
        }, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print(f"wrote {len(records)} synthetic records -> {out}")

if __name__ == "__main__":
    main()
