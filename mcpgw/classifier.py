"""Optional second layer: char n-gram TF-IDF + logistic regression injection detector (needs scikit-learn)."""
import json, pickle, sys


def train(jsonl_path, model_path):
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    rows = [json.loads(l) for l in open(jsonl_path)]
    pipe = make_pipeline(TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), sublinear_tf=True, min_df=2),
                         LogisticRegression(C=10, max_iter=1000, class_weight="balanced"))
    pipe.fit([r["text"] for r in rows], [r["label"] for r in rows])
    pickle.dump(pipe, open(model_path, "wb"))


def load(model_path):
    pipe = pickle.load(open(model_path, "rb"))   # only load models you trained yourself
    return lambda text: pipe.predict_proba([text])[0][1]


if __name__ == "__main__":
    train(sys.argv[1], sys.argv[2])
